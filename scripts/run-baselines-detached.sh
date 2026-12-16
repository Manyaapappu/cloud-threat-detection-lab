#!/usr/bin/env bash
# Start back-to-back baseline runs on lab-app that keep going even if this laptop
# sleeps or the AWS sign-in expires, and schedule the lab to stop afterwards.
# Export later with: scripts/export-run.sh <run-id> baseline <start> <end>
# (start/end times are in /var/log/lab-runs.jsonl on lab-app).
# Usage: scripts/run-baselines-detached.sh <minutes-per-run> <run-id> [<run-id> ...]
set -euo pipefail
cd "$(dirname "$0")/.."
minutes="$1"; shift
export AWS_PROFILE="${AWS_PROFILE:-lab-sandbox}" AWS_REGION="${AWS_REGION:-us-west-2}"
db_ip=$(terraform -chdir=terraform/envs/sandbox output -json private_ips | jq -r .data)

step=$(mktemp); trap 'rm -f "$step"' EXIT
{
  echo "install -m 0700 /dev/null /usr/local/bin/lab-baseline.py"
  echo "cat > /usr/local/bin/lab-baseline.py <<'PYEOF'"; cat scripts/traffic/baseline.py; echo 'PYEOF'
  echo "cat > /usr/local/bin/lab-baselines.sh <<'SHEOF'"
  cat <<SH
#!/usr/bin/env bash
export DB_PASSWORD=\$(aws ssm get-parameter --region $AWS_REGION --name /lab/postgres/app-password --with-decryption --query Parameter.Value --output text)
for run in $*; do
  start=\$(date -u +%Y-%m-%dT%H:%M:%SZ)
  summary=\$(python3 /usr/local/bin/lab-baseline.py --minutes $minutes --seed \$RANDOM --db-host $db_ip | tail -1)
  end=\$(date -u +%Y-%m-%dT%H:%M:%SZ)
  echo "{\"run_id\":\"\$run\",\"start\":\"\$start\",\"end\":\"\$end\",\"summary\":\$summary}" >> /var/log/lab-runs.jsonl
done
SH
  echo 'SHEOF'
  echo "chmod 700 /usr/local/bin/lab-baselines.sh"
  echo "systemd-run --unit=lab-baselines --collect /usr/local/bin/lab-baselines.sh"
  echo "systemctl is-active lab-baselines"
} > "$step"
scripts/ssm-run.sh app "$step"

# Stop every lab server 20 minutes after the last run, using the nightly-stop role.
runs=$#
at=$(TZ=America/Los_Angeles date -v+"$(( runs * minutes + 20 ))"M '+%Y-%m-%dT%H:%M:00')
role=$(aws iam get-role --role-name lab-nightly-stop --query Role.Arn --output text)
input=$(aws scheduler get-schedule --name lab-nightly-stop --query Target.Input --output text)
aws scheduler create-schedule --name "lab-stop-after-runs-$(date +%s)" \
  --schedule-expression "at($at)" --schedule-expression-timezone America/Los_Angeles \
  --flexible-time-window Mode=OFF --action-after-completion DELETE \
  --target "$(jq -nc --arg arn "$role" --arg in "$input" '{Arn:"arn:aws:scheduler:::aws-sdk:ec2:stopInstances",RoleArn:$arn,Input:$in}')" >/dev/null
echo "runs started: $*  ($minutes min each). Lab stops automatically at $at Pacific."
