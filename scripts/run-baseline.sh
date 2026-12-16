#!/usr/bin/env bash
# One baseline run: normal traffic on lab-app for N minutes, then export it.
# Usage: scripts/run-baseline.sh <run-id> [minutes] [seed]
set -euo pipefail
cd "$(dirname "$0")/.."
run_id="$1" minutes="${2:-90}" seed="${3:-$RANDOM}"
db_ip=$(AWS_PROFILE="${AWS_PROFILE:-lab-sandbox}" terraform -chdir=terraform/envs/sandbox output -json private_ips | jq -r .data)

# Wrap the Python generator in a small shell step for SSM.
step=$(mktemp); trap 'rm -f "$step"' EXIT
{
  echo 'export DB_PASSWORD=$(aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption --query Parameter.Value --output text)'
  echo "cat > /tmp/baseline.py <<'PYEOF'"; cat scripts/traffic/baseline.py; echo 'PYEOF'
  echo "python3 /tmp/baseline.py --minutes $minutes --seed $seed --db-host $db_ip; rm -f /tmp/baseline.py"
} > "$step"

start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "baseline $run_id: $minutes minutes from $start (seed $seed)"
SSM_TIMEOUT=$(( minutes * 60 + 900 )) scripts/ssm-run.sh app "$step"
end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
scripts/export-run.sh "$run_id" baseline "$start" "$end"
