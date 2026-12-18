# 2. Cutover (the outage)

The commands below are the ones run on the reference server (all-in-one, 4.14.11 to 5.0.0). `SERVER_IP` is the
address the agents use to reach the manager. Times are from that run: about 35 minutes from the export to collection
coming back.

## Export (the outage starts)

The export stops the 4.x manager and Filebeat before it copies, and leaves them stopped. The indexer and the
dashboard keep running.

```
set -a; . /root/secrets/v4.env; set +a      # V4_INDEXER_ADMIN_PASSWORD=..., V4_API_PASSWORD=...
./wazuh-migrate.sh export --no-prompt --passphrase-file /root/secrets/passphrase \
    -o /root/wazuh-export.tar.gz.gpg
```

- Read the report it writes (`export-report.md`): the "To do" list and the "Not carried" list.
- Copy the archive off the server and compare its checksum (about 250 MB here, with 1.5 million old alerts).
- The archive holds the agent keys and password hashes: store it like a password.

## Uninstall 4.x

With the **4.x** assistant:

```
bash wazuh-install.sh -u
```

## Install 5.0

```
bash wazuh-install-5.0.0.sh -a -as SERVER_IP
```

- **`-as` (`--agent-san`) is not optional in practice.** It puts the address the agents connect to in the
  certificate of the agent listener. Without it the certificate holds only localhost, and no 5.0 agent can verify the
  manager.
- About 15 minutes here.
- New passwords: indexer admin in `/etc/wazuh-indexer/export/credentials.env`, API in
  `/etc/wazuh-manager/export/credentials.env`. The installation log holds them in clear text too: note them, then
  `shred -u` the log.
- The API now listens on localhost only (4.x listened on every interface). Anything that called it from another
  host must go through SSH or the dashboard.
- New layout: the manager lives in `/var/wazuh-manager` and `/etc/wazuh-manager`. `/var/ossec` on the server is no
  longer the manager (see "agent 000" in [rebuild](03-rebuild.md)).

## Import, in two passes

The import asks questions through a `decisions.json` file: 4.x options the 5.0 schema does not know, 4.x fields to
map onto the 5.0 (ECS-like) schema, stock 4.x rules your rules depend on. With `--no-prompt` it stops and tells you
which answers are missing.

**Pass 1, everything but the ruleset**, to get collection back as soon as possible:

```
./wazuh-migrate.sh import /root/wazuh-export.tar.gz.gpg --no-prompt \
    --passphrase-file /root/secrets/passphrase --only agents,users,settings,dashboards,alerts
```

The agents came back with the same IDs and keys, still on 4.x, on the legacy port 1514. That is the end of the
outage.

**Pass 2, the ruleset**, once the questions are answered:

```
./wazuh-migrate.sh import /root/wazuh-export.tar.gz.gpg --no-prompt \
    --passphrase-file /root/secrets/passphrase --only ruleset
```

### Answering decisions.json

Each open question has an `action` (or a stock-rule mapping) to fill. Examples of the answers given here:

- 4.x group `agent.conf` options unknown to the 5.0 agent (`rootcheck` `check_dev`, `check_pids`, `frequency`):
  `"action": "omit"`, redone later for 5.0 agents.
- 4.x fields used by custom decoders and rules, mapped to 5.0 fields:
  `file` -> `file.path`, `uname` -> `file.owner`, `win.eventdata.targetUserName` -> `user.name`, a custom
  `av.signature` -> `threat.software.name`... (`"action": "map", "wcs": "<field>"`); fields nothing reads: `"action": "drop"`.
- Stock 4.x parent rules (`if_sid` on a stock rule) are mapped to a 5.0 integration and a selection, for example
  the FIM rules `550`/`553`/`554` -> integration `wazuh-fim` with `event.action` `modified`/`deleted`/`created`.
- Stock rules with no 5.0 counterpart, or not worth carrying: `"leave_out": true` with a `reason` (it lands in the
  report).

`examples/decisions-answers.py` shows how to fill them with a script, so the answers are reviewable and can be
replayed. Back up `decisions.json` before each edit.

## Old alerts

The 4.x alert history is loaded separately, and can run at night: the tool pauses when the indexer heap goes above
85%. Estimated at 3.5 hours here, it took 36 minutes for 1,476,229 alerts (374 pauses, nothing lost). They land in
`wazuh-legacy-4x-alerts-*` with a 90-day retention. 45 of the 58 imported saved objects worked on 5.0; the others
read 4.x indices that no longer exist.

## Clean up

When everything is imported and checked: `shred -u` the passphrase file, the 4.x password file and the
installation log, and delete the export archive (or keep it offline, it holds the agent keys).

Next: [what you have to rebuild](03-rebuild.md).
