#!/usr/bin/env bash
# Export one run from Wazuh to data/runs/<run-id>/ (gitignored).
# Usage: scripts/export-run.sh <run-id> <baseline|attack> <start-utc> <end-utc> [scenario]
set -euo pipefail
cd "$(dirname "$0")/.."
run_id="$1" kind="$2" start="$3" end="$4" scenario="${5:-}"
export AWS_PROFILE="${AWS_PROFILE:-lab-sandbox}" AWS_REGION="${AWS_REGION:-us-west-2}"
bucket=$(terraform -chdir=terraform/envs/sandbox output -raw logs_bucket)

scripts/ssm-run.sh wazuh scripts/export/export-on-wazuh.sh \
  RUN_ID="$run_id" RUN_KIND="$kind" START="$start" END="$end" SCENARIO="$scenario" \
  LOGS_BUCKET="$bucket" AWS_REGION="$AWS_REGION"

mkdir -p "data/runs/$run_id"
aws s3 cp --recursive --only-show-errors "s3://$bucket/exports/$run_id/" "data/runs/$run_id/"
jq '{run_id, kind, started_at, ended_at, events: (.files | map_values(.events))}' "data/runs/$run_id/manifest.json"
