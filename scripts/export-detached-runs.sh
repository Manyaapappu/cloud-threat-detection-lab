#!/usr/bin/env bash
# Export every finished run listed in /var/log/lab-runs.jsonl on lab-app.
# Usage: scripts/export-detached-runs.sh   (lab-app and lab-wazuh must be running)
set -euo pipefail
cd "$(dirname "$0")/.."
list=$(mktemp); trap 'rm -f "$list"' EXIT
echo 'cat /var/log/lab-runs.jsonl' > "$list"
scripts/ssm-run.sh app "$list" | grep '^{"run_id"' | while read -r line; do
  id=$(jq -r .run_id <<<"$line")
  [[ -f "data/runs/$id/manifest.json" ]] && { echo "$id already exported"; continue; }
  scripts/export-run.sh "$id" baseline "$(jq -r .start <<<"$line")" "$(jq -r .end <<<"$line")"
done
