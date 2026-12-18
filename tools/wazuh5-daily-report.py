#!/usr/bin/env python3
"""Daily security report by mail (replaces the 4.x <reports> block: level 12+).

Wazuh 5.0 has no <reports>. Run by cron shortly after midnight: findings of
the previous day (server local time) of level high or critical, and of the
migrated 4.x rules that were mailed, by rule and by agent, then the totals of
every level for context:
    5 0 * * * root /usr/local/sbin/wazuh5-daily-report
Settings: /etc/wazuh5-mail.json (shared with wazuh5-mail-alerts). Reads the
indexer with its admin client certificate and mails with the local sendmail.
--dry-run prints the report instead of mailing it.
"""
import datetime as dt
import json
import os
import ssl
import subprocess
import sys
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
MAILED_4X = sorted({str(i) for i in CFG.get("rules_4x", []) + CFG.get("monitor_rules_4x", [])})
DRY_RUN = "--dry-run" in sys.argv[1:]
LEVELS = ["critical", "high", "medium", "low", "informational"]


def search(body):
    ctx = ssl.create_default_context(cafile=f"{CERTS}/root-ca.pem")
    ctx.load_cert_chain(f"{CERTS}/admin.pem", f"{CERTS}/admin-key.pem")
    req = urllib.request.Request(f"{INDEXER}/{INDEX}/_search", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
        return json.load(r)


def main():
    today = dt.datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - dt.timedelta(days=1)
    rng = {"range": {"@timestamp": {"gte": start.isoformat(), "lt": today.isoformat()}}}
    important = {"bool": {"should": [
        {"terms": {"wazuh.rule.level": ["high", "critical"]}},
        {"terms": {"wazuh.rule.tags": [f"wazuh4.rule.{i}" for i in MAILED_4X]}}], "minimum_should_match": 1}}
    res = search({
        "size": 0,
        "track_total_hits": True,     # hits.total stops at 10,000 otherwise
        "query": {"bool": {"filter": [rng, important]}},
        "aggs": {
            "rules": {"terms": {"field": "wazuh.rule.title", "size": 50},
                      "aggs": {"level": {"terms": {"field": "wazuh.rule.level", "size": 1}},
                               "agents": {"terms": {"field": "wazuh.agent.name", "size": 10}}}},
            "agents": {"terms": {"field": "wazuh.agent.name", "size": 30}},
        },
    })
    total = search({"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [rng]}},
                    "aggs": {"level": {"terms": {"field": "wazuh.rule.level", "size": 10}},
                             "agents": {"terms": {"field": "wazuh.agent.name", "size": 30}}}})
    n = res["hits"]["total"]["value"]
    day = start.strftime("%Y-%m-%d")
    lines = [f"Wazuh daily security report for {day} (level high and critical, and the 4.x rules that were mailed).", ""]
    if not n:
        lines.append("No finding of that level.")
    else:
        lines.append(f"{n} finding(s).")
        lines += ["", "By rule:"]
        for b in res["aggregations"]["rules"]["buckets"]:
            lvl = b["level"]["buckets"][0]["key"] if b["level"]["buckets"] else "?"
            ag = ", ".join(f"{a['key']} ({a['doc_count']})" for a in b["agents"]["buckets"])
            lines.append(f"  {b['doc_count']:>6}  [{lvl}] {b['key'][:140]}")
            lines.append(f"          {ag}")
        lines += ["", "By agent:"]
        for b in res["aggregations"]["agents"]["buckets"]:
            lines.append(f"  {b['doc_count']:>6}  {b['key']}")
    lv = {b["key"]: b["doc_count"] for b in total["aggregations"]["level"]["buckets"]}
    lines += ["", "All findings of the day by level: " +
              ", ".join(f"{k} {lv.get(k, 0)}" for k in LEVELS) + f" (total {total['hits']['total']['value']})"]
    lines += ["All findings by agent: " + ", ".join(
        f"{b['key']} {b['doc_count']}" for b in total["aggregations"]["agents"]["buckets"])]
    if DRY_RUN:
        print("\n".join(lines))
        return
    msg = EmailMessage()
    msg["From"] = MAIL_FROM
    msg["To"] = MAIL_TO
    msg["Subject"] = f"Wazuh daily security report {day}: {n} finding(s) high+"
    msg.set_content("\n".join(lines) + f"\n\n-- \nWazuh dashboard: {DASHBOARD}\n")
    subprocess.run(["/usr/sbin/sendmail", "-t", "-oi"], input=msg.as_bytes(), check=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"wazuh5-daily-report: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
