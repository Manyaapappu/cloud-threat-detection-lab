#!/usr/bin/env bash
# Deploy detections/wazuh/lab_rules.xml to lab-wazuh, check it, and restart the manager.
set -euo pipefail
cd "$(dirname "$0")/.."
step=$(mktemp); trap 'rm -f "$step"' EXIT
{
  echo "cat > /var/ossec/etc/rules/lab_rules.xml <<'XMLEOF'"; cat detections/wazuh/lab_rules.xml; echo 'XMLEOF'
  echo 'chown wazuh:wazuh /var/ossec/etc/rules/lab_rules.xml; chmod 660 /var/ossec/etc/rules/lab_rules.xml'
  echo '/var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -iE "error|warn|critical" || echo "rules load cleanly"'
  echo 'systemctl restart wazuh-manager && echo "manager restarted"'
} > "$step"
scripts/ssm-run.sh wazuh "$step"
