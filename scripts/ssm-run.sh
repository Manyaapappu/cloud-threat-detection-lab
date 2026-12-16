#!/usr/bin/env bash
# Run a local script on a lab server through SSM Run Command (no SSH).
# Usage: scripts/ssm-run.sh <server-name> <script> [VAR=value ...]
# Example: scripts/ssm-run.sh wazuh scripts/install/wazuh-server.sh LOGS_BUCKET=my-bucket
set -euo pipefail
name="$1"; script="$2"; shift 2
: "${AWS_PROFILE:=lab-sandbox}" "${AWS_REGION:=us-west-2}"; export AWS_PROFILE AWS_REGION

id=$(aws ec2 describe-instances \
  --filters "Name=tag:Name,Values=lab-${name}" "Name=instance-state-name,Values=running" \
  --query 'Reservations[0].Instances[0].InstanceId' --output text)
[[ "$id" == i-* ]] || { echo "lab-${name} is not running" >&2; exit 1; }

# Prepend the variables, then send the script base64-encoded so quoting survives.
payload=$( { for kv in "$@"; do printf 'export %q\n' "$kv"; done; cat "$script"; } | base64 | tr -d '\n')
params=$(jq -nc --arg p "$payload" --arg t "${SSM_TIMEOUT:-3600}" '{commands:["echo \($p) | base64 -d > /tmp/lab-step.sh","bash /tmp/lab-step.sh; rc=$?; rm -f /tmp/lab-step.sh; exit $rc"],executionTimeout:[$t]}')

cid=$(aws ssm send-command --instance-ids "$id" --document-name AWS-RunShellScript \
  --comment "lab: $(basename "$script") on ${name}" --parameters "$params" \
  --query Command.CommandId --output text)
echo "sent $(basename "$script") to lab-${name} ($id), command $cid"

errors=0
while :; do
  if status=$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query Status --output text 2>/dev/null); then
    errors=0
  else
    status=Pending; errors=$((errors + 1))
    # Usually an expired sign-in. The command keeps running on the server.
    (( errors < 20 )) || { echo "lost contact with SSM (run 'aws sso login'); command $cid may still be running" >&2; exit 2; }
  fi
  case "$status" in Pending|InProgress|Delayed) sleep 15 ;; *) break ;; esac
done
aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" \
  --query '[StandardOutputContent,StandardErrorContent]' --output text | tail -60
echo "status: $status"
[[ "$status" == Success ]]
