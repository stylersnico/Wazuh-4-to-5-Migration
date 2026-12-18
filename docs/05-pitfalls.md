# 5. Pitfalls

Everything that cost time on the reference migration, in one list. Details are in the other documents.

## Install and import

- **`-as SERVER_IP` at install.** Without it the agent listener certificate holds only localhost and 5.0 agents
  cannot verify the manager.
- **The API user for the export is `wazuh`**, hard-coded. `wazuh-wui` does not work.
- **Blockers in `ossec.conf`**: `agents_disconnection_alert_time`, the `cis-cat` and `osquery` wodles. The 5.0
  manager does not start with them.
- **Imported rules land in the test space** and do nothing until promoted to custom.
- **10 detectors by default.** Past the limit, the rules of the remaining integrations never run, silently.
- **Content sync timeouts** (60 s) are too short to push hundreds of rules.
- **The installation log holds the new passwords in clear text.**

## Engine and content

- **An undecoded event is not indexed.** No archive to fall back on: check every log source after the migration.
- **Stock integrations can be disabled by default** (nginx was).
- **One post-filter per policy.** Extra post-filters are silently ignored: merge all silencers into one.
- **A post-filter drops the event, not only the alert.**
- **Rule titles are unique per space** (HTTP 409 otherwise).
- **JSON decoders must be children of `decoder/wazuh4-json/0`** when the migration created it.
- **Rules cannot match substrings of the raw line** (`message` is `match_only_text`, `event.original` is not
  indexed): evaluate in the decoder, pass tags.
- **The logtest test space has no stock decoders.** Use standard to see stock decoding.
- **5.0 agents send command output as `wazuh: output: '<alias>':`**, 4.x agents as `ossec: output: '<alias>':`.
  Content written for one does not see the other: write the decoder for both, or for each agent version you run.
- **Changing a rule's level needs an indexer restart.** After updating and promoting the rule and refreshing its
  detector, new findings kept the old level: Security Analytics caches rules for the findings it writes
  (`plugins.security_analytics.enriched_findings_rule_cache_max_size`, not dynamic). Stop the manager, restart the
  indexer, wait for green, start the manager.
- **Findings arrive a minute or two after their event time.** Monitors and scripts that read "the last N minutes"
  must look back further.

## Features gone

- No `wazuh-maild`, no `<reports>`, no syslog listener, no `wazuh-logtest`, no agent 000, no level 0 rules, no
  frequency rules, no Filebeat, no `wazuh-alerts-4.x-*`.
- **The stock pfSense/OPNsense decoder wants RFC 5424.** Traditional syslog format: nothing decoded, nothing
  indexed.
- **The agent buffer rules 202-204 are gone** and the buffer event is not decoded.
- **No active response to 4.x agents.**

## Agents

- **Upgrading an agent to 5.x cannot be undone.**
- **`client_buffer` is ignored**: the buffer is 4 x `<agent><batch><size>`.
- **Scheduled FIM scans produce no findings on 5.0 agents** (state only); realtime directories do.
- **The package upgrade keeps the old `<client>` block**: clean it, validate with `wazuh-agentd -t`.
- **Windows: the Defender channel can be missed at boot** (15007, never retried): delayed start.
- **No 5.x agent for FreeBSD.**

## After a reboot

- **Wait for the indexer to be green before starting the manager.** After the OS upgrade reboot, the manager came
  back while the indexer was still recovering (red), and 2,587 events were dropped. Make `wazuh-manager` wait for
  the cluster, or start it by hand.

## Operations

- **Automation that "dry runs" through an API may not.** Here, tasks launched with `dry_run` through the Semaphore
  API ran for real, because that Semaphore version ignores the parameter. Check before relying on it, especially
  with irreversible agent upgrades nearby.
- **Old alerts loading** is lighter than it looks (36 minutes for 1.5 million here, pausing on heap pressure), but
  run it at a quiet time.
