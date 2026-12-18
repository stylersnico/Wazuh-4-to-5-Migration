#!/usr/bin/env python3
"""Preflight check before an in-place Wazuh 4.x -> 5.0 migration.

Reads a 4.x configuration directory (default /var/ossec/etc, or a copy of it)
and lists:
  BLOCKER  options the 5.0 manager refused to start with;
  REBUILD  4.x features you use that 5.0 removed, and where docs/ covers them;
  RULES    your own rules and decoders that need hand work after the import.
Only reads files. Exit status 1 when a blocker is found.

    sudo ./wazuh4-preflight.py [/var/ossec/etc]
"""
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

ETC = sys.argv[1] if len(sys.argv) > 1 else "/var/ossec/etc"
findings = {"BLOCKER": [], "REBUILD": [], "RULES": [], "INFO": []}


def add(kind, text):
    findings[kind].append(text)


def parse_fragments(path):
    """Wazuh XML files hold several root elements (and ossec.conf may hold
    several <ossec_config>): wrap them so ElementTree can read them."""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    # 4.x rule files allow bare & and some odd entities: escape lone ampersands
    text = re.sub(r"&(?!(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", text)
    return ET.fromstring("<root>%s</root>" % text)


def text_of(el, tag):
    c = el.find(tag)
    return (c.text or "").strip() if c is not None else ""


# --- ossec.conf ---------------------------------------------------------------
conf_path = os.path.join(ETC, "ossec.conf")
try:
    conf = parse_fragments(conf_path)
except (OSError, ET.ParseError) as e:
    sys.exit("cannot read %s: %s" % (conf_path, e))

for g in conf.iter("global"):
    if g.find("agents_disconnection_alert_time") is not None:
        add("BLOCKER", "<global><agents_disconnection_alert_time>: remove it before the export (docs/01-prepare.md)")
    if text_of(g, "email_notification") == "yes":
        add("REBUILD", "email_notification=yes: 5.0 has no wazuh-maild -> tools/wazuh5-mail-alerts.py (docs/03-rebuild.md, Mail)")
for w in conf.iter("wodle"):
    name = w.get("name", "")
    if name in ("cis-cat", "osquery"):
        add("BLOCKER", "<wodle name=\"%s\">: remove it before the export (docs/01-prepare.md)" % name)
if list(conf.iter("email_alerts")):
    add("REBUILD", "<email_alerts> blocks: per-rule/per-group mail routing -> tools/wazuh5-mail-alerts.py, adapt the selection")
if list(conf.iter("reports")):
    add("REBUILD", "<reports>: no daily report in 5.0 -> tools/wazuh5-daily-report.py")
for r in conf.iter("remote"):
    if text_of(r, "connection") == "syslog":
        add("REBUILD", "<remote><connection>syslog</connection> on port %s: no syslog listener in 5.0 -> rsyslog + local agent "
            "(examples/rsyslog-wazuh5.conf; pfSense/OPNsense filterlog must be RFC 5424)" % (text_of(r, "port") or "514"))
if list(conf.iter("syslog_output")):
    add("REBUILD", "<syslog_output>: forwarding alerts by syslog is gone; read findings from the indexer instead")
if list(conf.iter("integration")):
    names = sorted({text_of(i, "name") for i in conf.iter("integration")})
    add("REBUILD", "<integration> (%s): check each one against 5.0 (the 4.x integratord scripts read 4.x alerts)" % ", ".join(names))
ars = [a for a in conf.iter("active-response") if a.find("command") is not None]
if ars:
    cmds = sorted({text_of(a, "command") for a in ars})
    add("REBUILD", "active responses (%s): a 5.0 manager sends none to 4.x agents (docs/03-rebuild.md)" % ", ".join(cmds))
for c in conf.iter("cluster"):
    if text_of(c, "disabled") == "no":
        add("INFO", "cluster enabled: this guide covers an all-in-one server only")
lf = [l for l in conf.iter("localfile")]
if lf:
    add("REBUILD", "%d <localfile> on the manager (agent 000): install a 5.0 agent on the server to keep reading them" % len(lf))
for tag in ("decoder_exclude", "rule_exclude"):
    for x in conf.iter(tag):
        name = os.path.basename((x.text or "").strip())
        own = os.path.exists(os.path.join(ETC, "decoders" if tag == "decoder_exclude" else "rules", name))
        add("RULES", "<%s> %s%s: 5.0 stock content is read-only and cannot be excluded; rebuild what the override "
            "changed (tools/wazuh5content.py)" % (tag, name, " replaced by your own copy" if own else ""))
if list(conf.iter("database_output")):
    add("REBUILD", "<database_output>: gone in 5.0")

# --- group agent.conf -----------------------------------------------------------
for p in sorted(glob.glob(os.path.join(ETC, "shared", "*", "agent.conf"))):
    try:
        root = parse_fragments(p)
    except ET.ParseError as e:
        add("INFO", "cannot parse %s: %s" % (p, e))
        continue
    group = os.path.basename(os.path.dirname(p))
    if list(root.iter("client_buffer")):
        add("REBUILD", "group %s: <client_buffer> is ignored by 5.0 agents -> <agent><batch><size> (docs/04-agents.md)" % group)
    rc = [o.tag for r in root.iter("rootcheck") for o in r if o.tag in
          ("check_dev", "check_pids", "frequency", "check_files", "check_trojans", "rootkit_files", "rootkit_trojans")]
    if rc:
        add("INFO", "group %s: rootcheck options the import asks about (%s): answer omit/keep in decisions.json" % (group, ", ".join(sorted(set(rc)))))

# --- own rules and decoders -------------------------------------------------------
own_decoders = {}
decoder_parents = []
for p in sorted(glob.glob(os.path.join(ETC, "decoders", "*.xml"))):
    try:
        root = parse_fragments(p)
    except ET.ParseError as e:
        add("INFO", "cannot parse %s: %s" % (p, e))
        continue
    for d in root.iter("decoder"):
        name = d.get("name", "")
        own_decoders.setdefault(name, os.path.basename(p))
        parent = text_of(d, "parent")
        if parent:
            decoder_parents.append((name, parent, os.path.basename(p)))
        if text_of(d, "plugin_decoder"):
            add("RULES", "decoder %s (%s) uses plugin_decoder %s: check how the import converted it"
                % (name, os.path.basename(p), text_of(d, "plugin_decoder")))
stock_parent = sorted({(n, par, f) for n, par, f in decoder_parents if par not in own_decoders})
for n, par, f in stock_parent:
    add("RULES", "decoder %s (%s) has the stock parent %s: the ruleset tool cannot recreate it, rebuild by hand "
        "(tools/wazuh5content.py)" % (n, f, par))

level0, freq, stock_if = [], [], []
for p in sorted(glob.glob(os.path.join(ETC, "rules", "*.xml"))):
    try:
        root = parse_fragments(p)
    except ET.ParseError as e:
        add("INFO", "cannot parse %s: %s" % (p, e))
        continue
    f = os.path.basename(p)
    for r in root.iter("rule"):
        rid = r.get("id", "?")
        if r.get("level") == "0":
            level0.append((rid, f))
        if r.get("frequency"):
            freq.append((rid, f, r.get("frequency"), r.get("timeframe", "?")))
        for tag in ("if_sid", "if_matched_sid"):
            for sid in re.split(r"[,\s]+", text_of(r, tag)):
                if sid.isdigit() and int(sid) < 100000:
                    stock_if.append((rid, f, sid))
if level0:
    add("RULES", "%d level 0 rule(s) (silencers): no level 0 in 5.0 -> one engine post-filter (docs/03-rebuild.md): %s"
        % (len(level0), ", ".join("%s (%s)" % x for x in level0[:15]) + (" ..." if len(level0) > 15 else "")))
if freq:
    add("RULES", "%d frequency rule(s): no frequency rules in 5.0 -> Alerting monitors (examples/frequency-monitor.json): %s"
        % (len(freq), ", ".join("%s (%s, %s in %ss)" % x for x in freq)))
if stock_if:
    sids = sorted({s for _, _, s in stock_if}, key=int)
    add("RULES", "%d rule(s) hang on stock 4.x rules (%s): the import asks to map each stock parent to a 5.0 integration "
        "or to leave it out (decisions.json)" % (len({r for r, _, _ in stock_if}), ", ".join(sids[:25]) + (" ..." if len(sids) > 25 else "")))

keys = os.path.join(ETC, "client.keys")
if os.path.exists(keys):
    try:
        with open(keys) as fk:
            n = sum(1 for l in fk if l.strip() and not l.split()[1].startswith(("!", "#")))
        add("INFO", "%d agent(s) in client.keys: they reconnect on 1514/1515 as 4.x agents; platforms without a 5.x agent "
            "(FreeBSD...) stay on 4.x for good (docs/04-agents.md)" % n)
    except (OSError, IndexError):
        pass

# --- report -------------------------------------------------------------------------
print("Wazuh 4.x -> 5.0 preflight on %s\n" % ETC)
for kind in ("BLOCKER", "REBUILD", "RULES", "INFO"):
    for t in findings[kind]:
        print("%-8s %s" % (kind, t))
if not any(findings.values()):
    print("Nothing found.")
print("\n%d blocker(s), %d feature(s) to rebuild, %d ruleset item(s)." % (
    len(findings["BLOCKER"]), len(findings["REBUILD"]), len(findings["RULES"])))
sys.exit(1 if findings["BLOCKER"] else 0)
