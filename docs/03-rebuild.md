# 3. Rebuild what 5.0 removed

The cutover takes half an hour. This part took the rest of the day.

## What changed underneath

| 4.x | 5.0 |
|---|---|
| `wazuh-analysisd`: XML decoders and rules on the manager | the **engine** runs decoders, filters and enrichment; **rules** (close to Sigma) run in the indexer (OpenSearch Security Analytics detectors) |
| alert, levels 0-15 | **finding**, levels informational, low, medium, high, critical |
| Filebeat ships alerts to `wazuh-alerts-4.x-*` | the manager indexes events (`wazuh-events-v5-<category>*`) itself; findings go to `wazuh-findings-v5-*` |
| `/var/ossec/etc/rules/*.xml` | content documents in the indexer (`wazuh-threatintel-*` indices), edited through the content manager API, in spaces **draft -> test -> custom**; stock content is the **standard** space |
| `wazuh-logtest` | `POST /_plugins/_content_manager/logtest/normalization` |
| level 0 rules | engine **filters** (one post-filter per policy) |
| `frequency=` / `timeframe=` rules | OpenSearch **Alerting** monitors |
| `wazuh-maild`, `<reports>` | nothing: see below |
| `<remote><connection>syslog` | nothing: see below |
| agent 000 (the manager watching itself) | nothing: install a 5.0 agent on the server |

An event that no decoder takes is **not indexed at all**. In 4.x it still reached the archives and could be found;
in 5.0 it simply disappears. Check every source after the migration (`tools/wazuh5content.py logtest` helps).

## Your migrated rules do nothing yet

The import puts your rules and decoders in the **test** space. They run only once promoted to custom, and only for
the integrations a Security Analytics detector covers.

1. Check them in the logtest with real lines from your logs.
2. Promote test -> custom (`GET` then `POST /_plugins/_content_manager/promote`).
3. Check that each integration has a detector. OpenSearch allows **10 detectors** by default: with the stock
   integrations plus yours it may not be enough, and the rules of the integrations left out never run. Raise
   `plugins.security_analytics.max_detectors` (14 here).
4. Pushing hundreds of rules can exceed the content sync timeouts (60 s by default). Raised here in
   `opensearch.yml`: `plugins.content_manager.security_analytics.sync_timeout_seconds: 900` and
   `plugins.content_manager.security_analytics.detector_timeout_seconds: 300`. The indexer log says `Security Analytics content sync degraded` when it happens.

## What the tool could not convert

The ruleset tool (1.3.0 in 5.0.0) cannot recreate a decoder whose parent is a **stock** decoder (for example a
custom child of `nginx-errorlog`), and it skips rules whose stock parents have no 5.0 counterpart. Those were
rebuilt by hand with `tools/wazuh5content.py`, which keeps your hand-made decoders, rules and filters in one
Python file and drives the API:

```
tools/wazuh5content.py --defs mycontent.py create      # create or update in the draft space
tools/wazuh5content.py --defs mycontent.py logtest     # run the samples of the file
tools/wazuh5content.py --defs mycontent.py promote draft
tools/wazuh5content.py --defs mycontent.py promote test
tools/wazuh5content.py --defs mycontent.py detectors   # one detector per integration
tools/wazuh5content.py --defs mycontent.py filters     # the single post-filter (silencers)
```

`tools/content.example.py` is a working example taken from production: a decoder for the 5.0 agent buffer event, the
stock 4.x rules 202-204 rebuilt on it, and two silencers. What was learned writing the real ones:

- **Match in the decoder, not in the rule.** `message` is `match_only_text` and `event.original` is not indexed,
  so a Sigma rule cannot match a substring of the raw line. Evaluate the conditions in the decoder (regex on the
  whole line) and hand them to the rule as tags (`array_append_unique('myapp.login.failed')`).
- **Rule titles must be unique within a space.** A duplicate gets HTTP 409.
- **A decoder for a JSON event must be a child of `decoder/wazuh4-json/0`** if the migration created it: that
  migrated decoder takes every JSON message first, and a sibling never runs.
- Stock integrations can be **disabled** by default. Nginx was: naxsi events were not indexed at all until it was
  enabled (Integrations in the dashboard, or the content manager API).
- The logtest space **test** has no stock decoders. Use **standard** to see how stock content decodes a line.
- Check the location: a decoder for a command output should require the command alias as location
  (`$wazuh.protocol.location`), or any local user who can write to a monitored log can forge its events.

## Level 0 silencers: one post-filter

Stock rules are read-only in 5.0, so a 4.x level 0 child that silenced a stock rule has no direct equivalent. The
replacement is an engine **post-filter** in the standard space (user overrides), which **discards the matching
event before indexing**: the event itself is gone, not just the alert. That is what a 4.x level 0 rule did too
(not stored), but keep the conditions narrow.

- **The engine runs only one post-filter per policy** (the first one). One filter per silencer looked fine and
  only the first one ran. Build a single filter whose check is `NOT (silencer 1) AND NOT (silencer 2) AND ...`.
- An event that **fails** the check is discarded: write each silencer as `NOT (...)`.
- Test each silencer in the logtest with the event it must drop **and** a close event it must keep (another user,
  another binary path). The trace shows `filter/<name>/0` with `success: false` when the event is dropped.

### Noise 4.x never had

Count findings per integration and per rule after a day or two: 5.0 ships stock rules 4.x did not have, and they
were most of the volume here (about 220,000 findings a day against 36,000 in 4.x):

- **Vulnerability findings** (`wazuh-vd`): one finding per CVE and package at every scan, about 50,000 a day. The
  state index already holds them (see below). Disable the detector through the Security Analytics detector API;
  the integration itself is protected and refuses edits. The choice is stored in the content manager's user
  overrides (`wazuh-user-overrides` in `wazuh-threatintel-policies-a`) and survives ruleset syncs.
- **Sysmon event 13**: every registry write, including svchost's autologger and time service churn, Veeam
  registering its event logs, lsass updating SAM. Add narrow silencer terms pinned on the process and key.
- **Windows Security log**: 4672 (special privileges) at every administrator logon, next to the 4624 you keep;
  and 5033 (the Windows Firewall driver starting at boot), which a stock rule titles "Unsigned kernel driver loaded"
  at level high, so it gets mailed every boot.
- **journald units**: a start/stop finding for every short-lived unit, such as one per monitoring agent connection.
- **FIM**: the stock FIM rules and any 4.x FIM rule you migrated both fire on the same change. Kept here on purpose.

About 32,000 findings a day after this.

## Frequency rules: Alerting monitors

`frequency`/`timeframe` rules become bucket-level monitors on the findings index (or on the events index when the
4.x rule counted raw events). The migration tool writes their definitions under
`.../ruleset-build/out/recipes/monitors/*.json` but does not create them. `examples/frequency-monitor.json` is one
of them (5 failed logins from one source in 5 minutes), with a mail action and the window shifted back as below.

- Findings are written a minute or two after the event time they carry. A monitor that runs every minute on
  `[now-2m, now]` misses some: shift the window back (`{{period_end}}||-240s` to `{{period_end}}||-120s`).
- Mail actions need a Notifications channel (`examples/notifications-channel.sh`).

## Mail: wazuh-maild is gone

`tools/wazuh5-mail-alerts.py` (cron, every minute) mails the findings 4.x would have mailed:

- the migrated 4.x rules that were mailed (level 12+ or `alert_by_email`), found by their tag
  `wazuh4.rule.<id>`;
- stock rules of level high or critical;
- at most N mails an hour (4.x `email_maxperhour`); past it, findings wait and go out together.

`tools/wazuh5-daily-report.py` replaces `<reports>`: the previous day's high and critical findings by rule and by
agent. Both read the indexer with the admin client certificate and send through the local MTA (`sendmail`). Both
have `--dry-run`.

One bug worth knowing: a CR or LF in a finding title (titles carry event data) made the mail library raise, and the
first version stopped sending anything until that finding left the lookback window. The published script cleans
headers.

## Syslog: no listener any more

5.0 has no `<remote><connection>syslog</connection>`. Let rsyslog receive it and write files that the server's own
agent reads (`<localfile>`): `examples/rsyslog-wazuh5.conf`.

- **The stock pfSense/OPNsense firewall decoder expects RFC 5424** (`<pri>1 ISO-time host prog pid - - msg`). With
  the traditional format nothing was decoded, so nothing was indexed, and no firewall block reached the indexer for
  hours. Write `filterlog` to its own file in RFC 5424.
- Use the time of reception with a zone: devices often send local time without one.

## Agent 000 is gone

`/var/ossec` on the server is no longer the manager. Install a 5.0 agent on the server itself (it takes
`/var/ossec`) for the local logs, the syslog files above and anything agent 000 watched.

## Active response to 4.x agents

A 5.0 manager sends no active response to 4.x agents. If you relied on it (YARA on new files was the case here),
something outside Wazuh has to read the findings and act; here a small service reads the FIM findings and runs the
scan over SSH.

## Dashboards

Saved objects built on `wazuh-alerts-*` fields break. Rebuild them on `wazuh-findings-v5-*` (`wazuh.rule.*`,
`wazuh.agent.*`) and `wazuh-events-v5-*`, and keep the old ones renamed "(4.x history)" while the legacy alerts are
kept. Set the Advanced settings the export report listed again.

## Vulnerabilities

Vulnerabilities live in the state index `wazuh-states-vulnerabilities-a`, not in findings. A report straight from
it lists everything: about 9,600 entries here, most of them CVEs with no fix available yet. Leave out the ones whose
status reads "All versions affected; no fixed version yet" or "Package default status" if you want something
actionable.
