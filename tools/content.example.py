"""Example definitions for wazuh5content.py.

Taken from the reference migration, where each piece runs in production:
  - the 5.0 agent buffer event (no stock decoder reads it, so it was not even
    indexed) and the stock 4.x rules 202-204 rebuilt on it;
  - two silencers as terms of the single post-filter.
Copy it, keep what applies, add your own decoders, rules and silencers.

    wazuh5content.py --defs mycontent.py create
    wazuh5content.py --defs mycontent.py logtest
    wazuh5content.py --defs mycontent.py promote draft
    wazuh5content.py --defs mycontent.py promote test
    wazuh5content.py --defs mycontent.py detectors
    wazuh5content.py --defs mycontent.py filters
"""
import wazuh5content as w
from wazuh5content import rx, rm, tag, meta, rule

w.AUTHOR = "manual (Wazuh 4.x migration)"
STATE = "/root/wazuh5-content/state.json"

SEC = "wazuh4-manual-security"          # integration title = logsource.product of its rules

# --- Decoder ---------------------------------------------------------------
# The 5.0 agent sends "1:wazuh-agent:{json}" when its send buffer (4 x
# <agent><batch><size>) passes agent.warn_level (warning), drops an event
# (full) or stays full agent.tolerance seconds (flooded). The location is set
# by the agent: the same JSON written to a log file arrives with the file's
# location, so the check requires location "wazuh-agent" (not forgeable from
# a log line).
AGENTBUF = (r'^\{"event\.module":"wazuh-agent",.*"event\.dataset":"wazuh-agent\.buffer",'
            r'.*"event\.action":"(warning|full|flooded|normal)"\}$')
DEC_AGENTBUF = {
    "name": "decoder/wazuh4-manual-agent-buffer/0",
    "enabled": True,
    # When the migration created decoder/wazuh4-json/0, it takes every JSON
    # message first: a JSON decoder must be its child, a sibling never runs.
    # Without a migrated wazuh4-json, pick the parent that sees the message
    # (check with: logtest standard).
    "parents": ["decoder/wazuh4-json/0"],
    "check": "regex_match($wazuh.protocol.location, %s) AND regex_match($message, %s)" % (rx(r"^wazuh-agent$"), rx(AGENTBUF)),
    "metadata": meta("wazuh4-manual-agent-buffer", "Buffer state event of 5.0 agents (event.dataset wazuh-agent.buffer)."),
    "normalize": [
        {"map": [
            {"event.action": "regex_extract($message, %s)" % rx(r'"event\.action":"(warning|full|flooded|normal)"')},
            {"tags": tag("wazuh4.feed.agent-buffer")},
        ]},
        # Conditions are evaluated here and handed to the rules as tags: rules
        # cannot match substrings of the raw line (message is match_only_text).
        {"check": "regex_match($message, %s)" % rx(r'"event\.action":"warning"'), "map": [{"tags": tag("wazuh4.agentbuf.warning")}]},
        {"check": "regex_match($message, %s)" % rx(r'"event\.action":"full"'), "map": [{"tags": tag("wazuh4.agentbuf.full")}]},
        {"check": "regex_match($message, %s)" % rx(r'"event\.action":"flooded"'), "map": [{"tags": tag("wazuh4.agentbuf.flooded")}]},
    ],
}

# --- Rules (stock 4.x 202-204) ---------------------------------------------
RULES_SEC = [
    rule(SEC, rid, level, title,
         {"sel": {"wazuh.integration.name": SEC, "tags": "wazuh4.agentbuf." + state}, "condition": "sel"},
         ["agent_flooding"], "stock 4.x ruleset, group agent_flooding")
    for rid, level, state, title in [
        (202, "low", "warning", "Agent event queue above its warning level (agent.warn_level)"),
        (203, "medium", "full", "Agent event queue is full: events may be lost"),
        (204, "high", "flooded", "Agent event queue is flooded: events are being dropped, check the agent's <agent><batch>"),
    ]
]

INTEGRATIONS = [
    {"title": SEC, "category": "security",          # events land in wazuh-events-v5-security
     "description": "Content the Wazuh 4.x migration tool could not build (by hand).",
     "decoders": [DEC_AGENTBUF], "rules": RULES_SEC},
]

# --- Logtest samples: (location, event[, queue]) ---------------------------
# Always add a sample that must NOT match next to each one that must.
SAMPLES = [
    ("wazuh-agent", '{"event.module":"wazuh-agent","event.category":"change","event.dataset":"wazuh-agent.buffer","event.severity":3,"event.action":"flooded"}'),
    # same JSON from a log file: must not be decoded as a buffer event
    ("/var/log/syslog", '{"event.module":"wazuh-agent","event.category":"change","event.dataset":"wazuh-agent.buffer","event.severity":3,"event.action":"flooded"}'),
]

# --- Silencers: ONE post-filter --------------------------------------------
# (key, description, check). Each check is "NOT (...)": an event that fails
# it is discarded before indexing (the event, not only the finding). 5.0
# field names: FIM file.path / file.owner (4.x uname) / event.action;
# Sysmon Image = process.executable, User "NT AUTHORITY\SYSTEM" = "SYSTEM".
def sysmon(code):
    return '$event.dataset == "sysmon" AND $event.code == "%s"' % code


FILTERS = [
    ("tmp-ansible", "Ansible and runc work files in /tmp owned by root: not alerted.",
     'NOT (regex_match($file.path, "^/tmp/(ansible_|runc-process)") AND $file.owner == "root")'),
    ("defender-gh", "GitHub release downloads resolved by Defender as SYSTEM (feed IOC on a shared CDN name).",
     "NOT (%s)" % " AND ".join([
         sysmon("22"),
         '$dns.question.name == "release-assets.githubusercontent.com"',
         '$user.name == "SYSTEM"',
         rm("process.executable", r"(?i)^C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[0-9.-]+\\MsMpEng\.exe$"),
     ])),
]
