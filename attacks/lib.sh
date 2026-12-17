#!/usr/bin/env bash
# Shared helpers for attack scripts. Every attack step is written to
# data/runs/<run-id>/labels.csv so chainhunt can be scored against ground truth.
set -euo pipefail
LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export AWS_PROFILE="${AWS_PROFILE:-lab-sandbox}" AWS_REGION="${AWS_REGION:-us-west-2}"
: "${RUN_ID:?set RUN_ID, e.g. RUN_ID=attack-cloud-001}"
LABELS="$LAB_ROOT/data/runs/$RUN_ID/labels.csv"
mkdir -p "$(dirname "$LABELS")"
[[ -f "$LABELS" ]] || echo "run_id,chain_id,step,technique,mitre_id,tactic,actor_host,target,start_utc,end_utc,expected_sources" > "$LABELS"

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# label <chain_id> <step> <technique> <mitre> <tactic> <actor> <target> <start> <end> <sources>
label() {
  local IFS=,
  echo "$RUN_ID,$*" >> "$LABELS"
  echo "  labelled: $3 ($4) $8 -> $9"
}

# Refuse to run anywhere but the sandbox account.
guard_sandbox() {
  local arn; arn=$(aws sts get-caller-identity --query Arn --output text)
  [[ "$arn" == *AWSReservedSSO_AdministratorAccess* ]] || { echo "not the lab-sandbox SSO role: $arn" >&2; exit 1; }
  aws ec2 describe-instances --filters Name=tag:Name,Values=lab-app --query 'Reservations[0].Instances[0].InstanceId' --output text | grep -q '^i-' \
    || { echo "lab-app not found: wrong account?" >&2; exit 1; }
}

instance_id() {
  aws ec2 describe-instances --filters "Name=tag:Name,Values=lab-$1" "Name=instance-state-name,Values=running" \
    --query 'Reservations[0].Instances[0].InstanceId' --output text
}
