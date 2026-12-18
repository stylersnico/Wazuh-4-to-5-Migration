#!/bin/bash
# Mail channel for Alerting monitors (frequency rules), Wazuh 5.0 all-in-one.
# An SMTP account (the local MTA, no auth: it relays with its own
# credentials) and an email channel "wazuh-mail" that monitor actions use as
# destination_id. Then create the monitor from examples/frequency-monitor.json.
# Run as root on the server: uses the indexer admin client certificate.
set -euo pipefail
FROM=wazuh@example.com
TO=security@example.com
C=/etc/wazuh-indexer/certs
q() { curl -sS --fail-with-body --cacert $C/root-ca.pem --cert $C/admin.pem --key $C/admin-key.pem \
        -H 'Content-Type: application/json' "https://127.0.0.1:9200$1" "${@:2}"; echo; }

q /_plugins/_notifications/configs -X POST -d '{
  "config_id": "wazuh-smtp-local",
  "config": {"name": "Local MTA", "description": "localhost:25, no auth: the MTA relays with its own credentials",
             "config_type": "smtp_account", "is_enabled": true,
             "smtp_account": {"host": "localhost", "port": 25, "method": "none", "from_address": "'"$FROM"'"}}}'

q /_plugins/_notifications/configs -X POST -d '{
  "config_id": "wazuh-mail",
  "config": {"name": "Wazuh mail", "description": "Mail for Alerting monitors",
             "config_type": "email", "is_enabled": true,
             "email": {"email_account_id": "wazuh-smtp-local", "recipient_list": [{"recipient": "'"$TO"'"}],
                       "email_group_id_list": []}}}'

# The monitor (bucket-level, every minute):
# q /_plugins/_alerting/monitors -X POST --data-binary @frequency-monitor.json
