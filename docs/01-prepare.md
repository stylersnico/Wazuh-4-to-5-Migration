# 1. Prepare (no outage)

Everything here can be done while Wazuh 4.x keeps running.

## Know what you are signing up for

- **There is no package upgrade from 4.x to 5.0.** "In place" means, on the same machine:
  1. export with the migration tool (`wazuh-migrate.sh export`),
  2. uninstall 4.x,
  3. fresh install of 5.0,
  4. import.
- Collection stops at the export and comes back at the end of the first import. Expect 30-60 minutes. Events
  produced by the agents during that window are lost: a 4.x agent buffers some of them, but it reloads its settings
  when it first connects to 5.0 and drops that buffer (all of it on Linux, part of it on Windows).
- **The real rollback is a VM snapshot** (or a full backup). The documented rollback needs the
  `wazuh-install-files.tar` of the original 4.x installation; if you no longer have it, the snapshot is all you have.
- Upgrading an agent to 5.x is **irreversible**. The manager can run 5.0 while every agent stays on 4.x for a while,
  so you do not have to move them on the same day.

## Run the preflight check

`tools/wazuh4-preflight.py` reads a 4.x configuration directory (default `/var/ossec/etc`) and lists:

- the options that stop the 5.0 manager from starting;
- every 4.x feature you use that 5.0 removed, and where this repository covers it;
- your own rules that will need hand work (level 0 silencers, frequency rules, decoders with a stock parent).

```
sudo tools/wazuh4-preflight.py            # or: tools/wazuh4-preflight.py /path/to/copy/of/etc
```

It only reads files. Its exit status is 1 when a blocker is found.

## Remove the blockers from ossec.conf

The 5.0 manager refused to start with these in the 4.14 configuration:

- `<agents_disconnection_alert_time>` in `<global>`;
- `<wodle name="cis-cat">` and `<wodle name="osquery">`.

Remove them before the export, so the exported configuration is clean.

## Gather the secrets the tool asks for

| What | Why |
|---|---|
| Indexer `admin` password (4.x) | the export reads users, dashboards and old alerts |
| API user **`wazuh`** password (4.x) | the name is hard-coded: `wazuh-wui` does not work. If you do not know it, reset it through the API while authenticated as `wazuh-wui` |
| A passphrase, 12 characters or more | encrypts the export (GPG). Store it in your password manager **first**: without it the export cannot be read |

Put them in files readable by root only (`install -m 600 /dev/null /root/secrets/...`), never on the command line.
The tool reads the two 4.x passwords from the environment variables `V4_INDEXER_ADMIN_PASSWORD` and
`V4_API_PASSWORD`.

## Back up what the tool does not carry

The export carries agents and their keys, groups, users, `ossec.conf`, internal options, `api.yaml`, your own
rules, decoders and lists, saved objects (dashboards) and the old alerts. Copy the rest off the server anyway:

- `/var/ossec/etc` (whole), `/var/ossec/active-response/bin` (your scripts), `/var/ossec/api/configuration`;
- `/etc/wazuh-indexer`, `/etc/wazuh-dashboard`, `/etc/filebeat`;
- the dashboard saved objects as ndjson (`POST /api/saved_objects/_export` on the dashboard), as a second copy;
- your own scripts, cron jobs, logrotate and rsyslog files that talk to Wazuh;
- the dashboard **Advanced settings** you changed: they are not carried (the export report lists them).

## Download and verify the tools

```
V=5.0.0
B=https://packages.wazuh.com/production/5.x
curl -fO $B/installation-assistant/wazuh-migrate-$V.sh
curl -fO $B/checksums/wazuh/$V/wazuh-migrate-$V.sh.sha512
echo "$(cut -d' ' -f1 wazuh-migrate-$V.sh.sha512)  wazuh-migrate-$V.sh" | sha512sum -c -
mv wazuh-migrate-$V.sh wazuh-migrate.sh && chmod +x wazuh-migrate.sh
./wazuh-migrate.sh --self-test
```

Same for the installation assistant `wazuh-install-$V.sh` and its `.sha512`. Keep the 4.x assistant too
(`https://packages.wazuh.com/4.14/wazuh-install.sh`, adjust to your 4.x branch): it is the one that uninstalls 4.x.

## Check the platform

- Wazuh 5.0 asks for 8 GB of RAM for an all-in-one server. The server this was written from has 5.8 GB and runs,
  but that is outside support: plan for 8 GB.
- Central components (manager, indexer, dashboard): Wazuh recommends Amazon Linux 2023, Ubuntu 24.04 and 26.04,
  RHEL 9 and 10, 64-bit x86 or ARM. **Ubuntu 22.04 is not in the list**: move to 24.04 or 26.04 first. The reference
  server was on 24.04 for the migration and moved to 26.04.1 the same evening.
- FreeBSD (and any platform without a 5.x agent) stays on a 4.x agent: see [agents](04-agents.md).

## Last step before the cutover

Take the VM snapshot. Powered off is the safest.
