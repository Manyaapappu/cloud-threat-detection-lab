#!/usr/bin/env bash
# Validate every Sigma rule and convert it to Splunk SPL (detections/sigma/splunk/).
# Fails if any rule has an error or issue, or doesn't convert. Used by `make sigma` and CI.
set -euo pipefail
cd "$(dirname "$0")"
SIGMA=${SIGMA:-../../.venv/bin/sigma}
"$SIGMA" check --fail-on-error --fail-on-issues rules
mkdir -p splunk
for f in rules/*.yml; do
  n=$(basename "$f" .yml)
  if grep -q '^correlation:' "$f"; then
    # A correlation rule needs the rule it counts; that rule's id is listed under correlation.rules.
    base=$(grep -l "^id: $(awk '/^  rules:/{getline; print $2}' "$f")$" rules/*.yml)
    "$SIGMA" convert -t splunk -p splunk-lab-pipeline.yml "$f" "$base" 2>/dev/null | sed '/^$/d' > "splunk/$n.spl"
  else
    "$SIGMA" convert -t splunk -p splunk-lab-pipeline.yml "$f" 2>/dev/null > "splunk/$n.spl"
  fi
  [ -s "splunk/$n.spl" ] || { echo "conversion produced nothing: $f" >&2; exit 1; }
done
echo "converted $(ls rules/*.yml | wc -l | tr -d ' ') rules to splunk/"
