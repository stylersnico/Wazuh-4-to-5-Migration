#!/usr/bin/env python3
"""Answer the import questions of wazuh-migrate.sh in decisions.json, by script.

The import with --no-prompt stops and lists the answers it misses. Writing
them in a script keeps them reviewable and lets you replay them after a new
export. The answers below are examples from the reference migration: adapt
the keys to what YOUR decisions.json asks (the keys must already exist; the
script says which do not).

    ./decisions-answers.py /root/wazuh-migrate/import/decisions.json

A copy of the file is kept next to it (.bak-<time>) before it is written.
"""
import json, shutil, sys, time

path = sys.argv[1] if len(sys.argv) > 1 else "/root/wazuh-migrate/import/decisions.json"
shutil.copy2(path, "%s.bak-%d" % (path, time.time()))
d = json.load(open(path))
r = d["ruleset"]

# Stock 4.x rules your rules hang on (if_sid): map each to a 5.0 integration
# (and a selection that narrows it), or leave it out with a reason.
fim = lambda act, cat: {"integration": "wazuh-fim", "selection": {"event.action": act, "event.category": cat}}
STOCK = {
    "rule:550": fim("modified", "file"), "rule:553": fim("deleted", "file"), "rule:554": fim("created", "file"),
    "rule:510": {"integration": "wazuh-rootcheck", "selection": {"wazuh.integration.name": "wazuh-rootcheck"}},
    "rule:530": {"integration": "wazuh-command-monitoring", "selection": {"wazuh.integration.name": "wazuh-command-monitoring"}},
    "rule:504": {"leave_out": True, "reason": "Agent disconnection is watched by the monitoring system instead."},
    "rule:23505": {"leave_out": True, "reason": "4.x vulnerability alerts; 5.0 keeps vulnerabilities in the state index."},
}

# 4.x fields of your decoders and rules -> 5.0 fields ("wcs"), or dropped.
FIELDS = {
    "win.eventdata.targetUserName": {"action": "map", "wcs": "user.name"},
    "win.eventdata.subStatus": {"action": "drop"},
    "dstserver": {"action": "map", "wcs": "destination.domain"},
}

# Category of your own integrations (the events index they land in:
# wazuh-events-v5-<category>).
CATEGORIES = {"my-app": "security"}

# Options of the group agent.conf files the 5.0 agent does not know.
GROUP_OPTIONS = {
    ("default", "agent.conf:/agent_config[1]/rootcheck[1]/check_dev[1]"): "omit",
}

done, missing = [], []
for k, v in STOCK.items():
    (r["stock"][k].update(v), done.append(k)) if k in r["stock"] else missing.append(k)
for k, v in FIELDS.items():
    (r["fields"][k].update(v), done.append(k)) if k in r["fields"] else missing.append(k)
for k, cat in CATEGORIES.items():
    if k in r.get("integrations", {}):
        r["integrations"][k].update({"category": cat, "category_source": "user"})
        done.append("integration:" + k)
    else:
        missing.append("integration:" + k)
for (group, key), action in GROUP_OPTIONS.items():
    g = d.get("groups-post-upgrade", {}).get(group, {})
    if key in g:
        g[key].update({"action": action, "reason": "unknown to the 5.0 agent schema"})
        done.append(group + ":" + key)
    else:
        missing.append(group + ":" + key)

json.dump(d, open(path, "w"), indent=1, ensure_ascii=False)
print("answered:", len(done))
if missing:
    print("not asked in this file (check the keys):", missing)
print("stock rules still open:",
      [k for k, v in r["stock"].items() if not v.get("integration") and not v.get("leave_out")])
print("required fields still open:",
      [k for k, v in r["fields"].items() if v.get("required") and not v.get("action")])
