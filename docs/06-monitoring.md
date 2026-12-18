# 6. Monitoring the 5.0 server

Most "Wazuh is broken" moments after the migration were silent: nothing indexed, a detector missing, an agent
flooding. `checkmk/wazuh5_health` is a Checkmk local check that turns them into services. It is plain shell and
Python printing the local check format, so it is easy to port to another monitoring system.

| Service | What it watches |
|---|---|
| Wazuh indexer cluster | green / yellow / red, unassigned shards |
| Wazuh agents | disconnected agents (from the manager's `global.db`), with optional daily windows for hosts that are off on purpose |
| Wazuh engine drops | events dropped by the engine router and the indexer connector **in the last hour** (the counters run since the manager started; the check keeps samples to compute the hourly part), and indexer queue usage |
| Wazuh newest event | age of the newest event in `wazuh-events-v5-*`: collection stopped |
| Wazuh newest finding | age of the newest finding: detectors not running |
| Wazuh content sync | "Security Analytics content sync degraded" in the indexer log in the last hour: rules or detectors not pushed |
| Wazuh certificates | days left on the indexer, dashboard and manager certificates |
| Wazuh API, Wazuh dashboard HTTPS | answering locally (the API listens on localhost only in 5.0) |

Install:

```
install -m 750 checkmk/wazuh5_health /usr/lib/check_mk_agent/local/wazuh5_health
```

Thresholds and offline windows go in `/etc/default/wazuh5_health`:

```
EVENT_AGE_WARN_MIN=15
EVENT_AGE_CRIT_MIN=60
FINDING_AGE_WARN_MIN=120
FINDING_AGE_CRIT_MIN=360
CERT_WARN_DAYS=30
CERT_CRIT_DAYS=14
AGENTS_OFFLINE_OK='[{"name":"backup-host","from":"22:00","to":"06:00"}]'
```

Notes:

- The check reads the indexer with the admin client certificate: it must run as root.
- The "newest finding" thresholds depend on your volume: on a quiet installation, hours without a finding can be
  normal.
- The engine metrics come from `wazuh-metrics-normalization`, reported every 10 minutes.
- If your monitoring checked the 4.x API certificate from outside, that no longer works (API on localhost): the
  "Wazuh certificates" service covers it.
