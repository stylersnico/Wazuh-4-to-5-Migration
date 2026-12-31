# Wazuh 4.x to 5.0: in-place migration resources

Field notes, tools and examples from an in-place migration of a Wazuh 4.14 all-in-one server to **Wazuh 5.0.0**
(December 2026): same VM, export with the migration tool, uninstall 4.x, fresh 5.0 install, import. The cutover
takes about half an hour. Rebuilding what 5.0 no longer does took the rest of the day: this repository is that
part, so you can plan for it.

The story of the migration and the step-by-step procedure:

- Blog post: [My in-place migration from Wazuh 4.14 to 5.0, and everything I had to rebuild](https://www.abyssproject.net/en/2026/12/my-in-place-migration-from-wazuh-4-14-to-5-0-and-everything-i-had-to-rebuild/) (English) ·
  [Ma migration de Wazuh 4.14 vers 5.0 sur place, et tout ce qu'il a fallu reconstruire](https://www.abyssproject.net/2026/12/ma-migration-de-wazuh-4-14-vers-5-0-sur-place-et-tout-ce-quil-a-fallu-reconstruire/) (French)
- Wiki: [Migrating Wazuh 4.14 to 5.0 in place](https://www.abyssproject.net/en/wiki/wazuh/migration-4-5/) (English) ·
  [Migrer Wazuh 4.14 vers 5.0 sur place](https://www.abyssproject.net/wiki/wazuh/migration-4-5/) (French)

## What 5.0 removes that you probably use

- `wazuh-maild` (alert mails) and `<reports>` (daily report)
- the syslog listener (`<remote><connection>syslog</connection>`)
- level 0 rules (silencers) and frequency rules
- `wazuh-logtest`, Filebeat, the `wazuh-alerts-4.x-*` index
- agent 000 (the manager watching its own logs)
- active response to 4.x agents
- inventory, vulnerability and FIM state from 4.x agents
- the agent buffer rules 202-204, and `client_buffer` on agents

## Contents

| | |
|---|---|
| [docs/01-prepare.md](docs/01-prepare.md) | before the outage: blockers, secrets, backups, tool download and checksums |
| [docs/02-cutover.md](docs/02-cutover.md) | the real commands: export, uninstall, install (`-as`!), import in two passes, decisions.json, old alerts |
| [docs/03-rebuild.md](docs/03-rebuild.md) | the new engine, promoting migrated rules, hand-made content, silencers, monitors, mail, syslog |
| [docs/04-agents.md](docs/04-agents.md) | 4.x agents on 5.0, upgrading (irreversible), the `<agent>` block, buffer, Windows, FIM, FreeBSD |
| [docs/05-pitfalls.md](docs/05-pitfalls.md) | everything that cost time, in one list |
| [docs/06-monitoring.md](docs/06-monitoring.md) | health checks for the 5.0 server |
| `tools/wazuh4-preflight.py` | reads a 4.x `etc/` and lists blockers, features to rebuild and rules needing hand work |
| `tools/wazuh5content.py`, `tools/content.example.py` | hand-made decoders, rules and the single silencer post-filter, kept in one Python file and pushed through the content manager API |
| `tools/wazuh5-mail-alerts.py` | replaces `wazuh-maild`: mails the findings 4.x would have mailed, with an hourly limit |
| `tools/wazuh5-daily-report.py` | replaces `<reports>` |
| `checkmk/wazuh5_health` | Checkmk local check: cluster, agents, engine drops, newest event and finding, content sync, certificates |
| `examples/` | rsyslog for 5.0 (RFC 5424 for pfSense/OPNsense), the agent `<agent>` block, a frequency rule as an Alerting monitor, the mail channel, decisions.json answers by script, the mail scripts' settings |

## Where it comes from, and its limits

- **One server**: all-in-one, about 1.2 million events a day, 9 agents (Debian, Windows Server 2025, one FreeBSD
  that stays on 4.x), many custom rules. Not a cluster.
- **5.0.0 only.** Later 5.0.x releases may fix some of the pitfalls listed here (or change the APIs used).
- The tools are generic versions of the scripts that run on that server. They were checked against it
  (mail and report dry runs, content logtest, monitor dry run, health check, preflight on the saved 4.14
  configuration); the parts that write content (`create`, `promote`, `detectors`, `filters`) are the production
  code with the settings moved to a definitions file, and were not re-run in this form. Read them, and start with
  `logtest`.
- The tools read the indexer with its admin certificate or admin password: run them as root on the server, and
  keep them out of reach of other users.

Related: [Wazuh-Antimalware-Stack](https://github.com/stylersnico/Wazuh-Antimalware-Stack) (the full Ansible roles
running on that server, Wazuh 5.0 version).

## License

GPL-3.0, see [LICENSE](LICENSE).
