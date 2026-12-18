# 4. Agents

## 4.x agents on a 5.0 manager

After the import, the agents reconnect with the same IDs and keys, still on 4.x, on the legacy ports 1514/1515.
What a 5.0 manager does with them, as observed on 5.0.0:

- log events, command outputs, rootcheck and **FIM events** (realtime and scheduled scans) are accepted
  and become findings;
- **inventory, vulnerability and FIM state** data are refused;
- **no active response** is sent to them.

Keep 1514/1515 open as long as one 4.x agent remains.

## Upgrading agents to 5.0

```
/var/wazuh-manager/bin/agent_upgrade -a <ID>     # WPK, from the manager
```

- The manager hands out upgrade tasks about every 15 minutes: be patient before retrying.
- 5.0 agents connect to port **1517** (TCP); open it on the manager's firewall first. Upgraded agents kept their
  keys: no new enrolment was needed.
- **There is no way back** from 5.x to 4.x on an agent. Start with one agent whose events you know well, check events,
  findings and anything that depends on them, then do the others.
- If you automate agent updates (Ansible, etc.), make those playbooks refuse to run without an explicit variable:
  an accidental run is irreversible.

## Clean the agent configuration after the upgrade

The package upgrade keeps the 4.x `ossec.conf`. The 5.0 agent reads only `<server>` from the old `<client>` block
and warns about the rest; it ignores `<client_buffer>` and the old rootcheck trojan options. Replace `<client>` with
an `<agent>` block (`examples/agent-block.xml`) and check every edit with:

```
/var/ossec/bin/wazuh-agentd -t -c /var/ossec/etc/ossec.conf
```

before restarting the agent. Options removed here: `<client_buffer>`; in `<rootcheck>`: `check_files`,
`check_trojans`, `rootkit_files`, `rootkit_trojans`; `<max_eps>` inside `<synchronization>` blocks; syscheck
`<scan_on_start>`; sca `<skip_nfs>`.

## Buffer: client_buffer is gone

In 5.0 the agent sends back to back with no events-per-second pacing, and buffers at most **4 x
`<agent><batch><size>`** bytes (default 1 MiB, so 4 MiB). Beyond that it drops the newest events.

- A Windows host whose Sysmon writes thousands of events in a burst (here: a weekly backup agent mounting WinRE)
  overflowed the default. `<agent><batch><size>4MB</size></batch></agent>` in the group `agent.conf` gives 16 MiB
  of buffer, and each request stays under the manager's 5 MiB body limit (`remoted.auth_max_body_size`).
- The 4.x buffer rules 202-204 (buffer warning, full, flooded) have no 5.0 rule. The 5.0 agent still reports its
  buffer state, as a JSON event (`event.dataset` `wazuh-agent.buffer`, location `wazuh-agent`), but no stock
  decoder reads it, so it is not even indexed. `tools/content.example.py` includes a decoder and three rules for it.

## Windows

- **Delayed start.** At boot the agent subscribed to the Defender channel before it existed (EvtSubscribe error
  15007) and never retried: no Defender event until the next agent restart. Starting the service delayed fixed it.
- **Bookmarks.** `<only-future-events>no</only-future-events>` on each event channel makes the agent keep a bookmark
  and resume after it, so events written while it was stopped (boot, restart, upgrade) are still read.

## FIM: scheduled scans no longer alert on 5.0 agents

On a **5.0 agent**, what a scheduled FIM scan finds goes only to the state index (`wazuh-states-fim-files-a`): no
event, no finding. Only `realtime` directories produced findings here. Anything that reacted to a FIM
alert from the scheduled scan (a scan on arrival, a mail) must use realtime directories, or read the state index.

(A 4.x agent connected to 5.0 still sends events for its scheduled scans: they do become findings.)

## Platforms without a 5.x agent

There is no 5.x agent for FreeBSD. Such hosts stay on 4.x for good, with the limits above: no inventory, no
vulnerability state, no FIM state, no active response. Stand-ins used here: a command `<localfile>` that hashes
the important files and reports changes (FIM), and one that runs `pkg audit` daily (vulnerabilities), each with its
own decoder and rules.

## The server's own agent

Agent 000 is gone: install a 5.0 agent on the manager host (see [rebuild](03-rebuild.md)).
