#!/usr/bin/env python3
"""Mail Wazuh 5.0 findings, as the 4.x manager did (email_notification).

Wazuh 5.0 has no wazuh-maild. Run every minute from cron, as root:
    * * * * * root /usr/local/sbin/wazuh5-mail-alerts
it mails the findings of:
  - the migrated 4.x rules that were mailed (level 12 or more, or
    <options>alert_by_email</options>), found by their tag wazuh4.rule.<id>;
  - the stock rules (space "standard") of the levels in stock_levels.
At most max_per_hour mails an hour (4.x email_maxperhour): past that,
findings wait and go out together in the next mail allowed. Several new
findings in one run are one mail.
Frequency rules are Alerting monitors: they mail through a Notifications
channel, not through this script.

Settings: /etc/wazuh5-mail.json (see examples/wazuh5-mail.json), shared with
wazuh5-daily-report. Reads the indexer with its admin client certificate
(root only) and sends with the local sendmail (Postfix, msmtp...).
State: /var/lib/wazuh5-mail-alerts/state.json
--dry-run prints what would be mailed and changes nothing.
"""
import datetime as dt
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request
from email.message import EmailMessage

CERTS = "/etc/wazuh-indexer/certs"
INDEXER = "https://127.0.0.1:9200"
INDEX = "wazuh-findings-v5-*"
CONFIG = os.environ.get("WAZUH5_MAIL_CONFIG", "/etc/wazuh5-mail.json")
with open(CONFIG) as _f:
    CFG = json.load(_f)
MAIL_FROM = CFG["from"]
MAIL_TO = CFG["to"]
DASHBOARD = CFG.get("dashboard_url", "").rstrip("/") + "/"
MAX_PER_HOUR = int(CFG.get("max_per_hour", 12))
LOOKBACK_MIN = 20          # findings are written up to a few minutes after their event time
STATE = "/var/lib/wazuh5-mail-alerts/state.json"
# 4.x rules mailed (level >= 12 or alert_by_email), frequency rules excepted (monitors)
MAILED_4X = [str(i) for i in CFG.get("rules_4x", [])]
STOCK_LEVELS = CFG.get("stock_levels", ["high", "critical"])
DRY_RUN = "--dry-run" in sys.argv[1:]
FIELDS = ["source.ip", "destination.domain", "url.original", "user.name", "file.path", "process.name",
          "rule.name", "rule.id", "event.action", "event.reason", "threat.software.name"]


def search(body):
    ctx = ssl.create_default_context(cafile=f"{CERTS}/root-ca.pem")
    ctx.load_cert_chain(f"{CERTS}/admin.pem", f"{CERTS}/admin-key.pem")
    req = urllib.request.Request(f"{INDEXER}/{INDEX}/_search", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
        return json.load(r)["hits"]["hits"]


def get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"sent": {}, "mails": [], "pending": []}


def save_state(st):
    if DRY_RUN:
        return
    os.makedirs(os.path.dirname(STATE), mode=0o700, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, STATE)


def describe(h):
    s = h["_source"]
    r = s.get("wazuh", {}).get("rule", {})
    tags = r.get("tags") or []
    old = [t.split(".")[-1] for t in tags if t.startswith("wazuh4.rule.")]
    lines = [
        f"Time:        {s.get('@timestamp', '?')}",
        f"Agent:       {get(s, 'wazuh.agent.name') or '?'} ({get(s, 'wazuh.agent.id') or '?'})",
        f"Rule:        {r.get('title', '?')}",
        f"Level:       {r.get('level', '?')}" + (f"  (Wazuh 4.x rule {', '.join(old)})" if old else ""),
        f"Source:      {get(s, 'wazuh.integration.name') or '?'} / {get(s, 'wazuh.protocol.location') or '?'}",
    ]
    for f in FIELDS:
        v = get(s, f)
        if v not in (None, "", []):
            lines.append(f"{f + ':':<13}{v}")
    orig = get(s, "event.original") or get(s, "message")
    if orig:
        lines.append(f"Log:         {str(orig)[:1500]}")
    return "\n".join(lines)


def clean(text, header=False):
    """Finding titles and fields carry event data (command lines, file names).
    A CR or LF in a header makes EmailMessage raise, and a lone surrogate makes
    the encoding fail: either would stop every mail until the finding leaves
    the lookback window. Control characters become spaces in the subject."""
    text = str(text).encode("utf-8", "replace").decode("utf-8")
    if header:
        text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return text


def subject_of(h):
    s = h["_source"]
    r = s.get("wazuh", {}).get("rule", {})
    return f"Wazuh {r.get('level', '?')}: {r.get('title', '?')[:120]} on {get(s, 'wazuh.agent.name') or '?'}"


def send(subject, text):
    if DRY_RUN:
        print(f"--- would mail to {MAIL_TO}\nSubject: {clean(subject, header=True)}\n\n{clean(text)}\n")
        return
    msg = EmailMessage()
    msg["From"] = MAIL_FROM
    msg["To"] = MAIL_TO
    msg["Subject"] = clean(subject, header=True)
    msg.set_content(clean(text) + f"\n\n-- \nWazuh dashboard: {DASHBOARD}\n")
    subprocess.run(["/usr/sbin/sendmail", "-t", "-oi"], input=msg.as_bytes(), check=True)


def main():
    now = time.time()
    st = load_state()
    st["sent"] = {k: v for k, v in st["sent"].items() if v > now - 6 * 3600}
    st["mails"] = [t for t in st["mails"] if t > now - 3600]
    query = {
        "size": 500,
        "sort": [{"@timestamp": "asc"}],
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": f"now-{LOOKBACK_MIN}m"}}}],
            "should": [
                {"terms": {"wazuh.rule.tags": [f"wazuh4.rule.{i}" for i in MAILED_4X]}},
                {"bool": {"filter": [{"terms": {"wazuh.rule.level": STOCK_LEVELS}},
                                     {"term": {"wazuh.space.name": "standard"}}]}},
            ],
            "minimum_should_match": 1}},
    }
    if DRY_RUN:
        query["query"]["bool"]["filter"] = [{"range": {"@timestamp": {"gte": "now-%dm" % int(os.environ.get("LOOKBACK", LOOKBACK_MIN))}}}]
    hits = search(query)
    new = [h for h in hits if h["_id"] not in st["sent"]]
    for h in new:
        st["sent"][h["_id"]] = now
    pending = st["pending"] + [{"subject": subject_of(h), "text": describe(h)} for h in new]
    if not pending:
        save_state(st)
        return
    if len(st["mails"]) >= MAX_PER_HOUR:
        st["pending"] = pending[-200:]     # held until the hour allows another mail
        save_state(st)
        return
    if len(pending) == 1:
        subject, text = pending[0]["subject"], pending[0]["text"]
    else:
        subject = f"Wazuh: {len(pending)} alerts ({pending[0]['subject'][:80]} ...)"
        text = f"{len(pending)} alerts since the last mail.\n\n" + "\n\n".join(
            f"--- {i + 1}/{len(pending)}: {p['subject']}\n{p['text']}" for i, p in enumerate(pending))
    try:
        send(subject, text)
    except Exception:
        st["pending"] = pending[-200:]     # kept for the next run instead of lost
        save_state(st)
        raise
    st["mails"].append(now)
    st["pending"] = []
    save_state(st)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # cron mails root on output: keep it short
        print(f"wazuh5-mail-alerts: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
