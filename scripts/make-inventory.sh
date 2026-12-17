#!/usr/bin/env bash
# Write data/inventory.json for chainhunt: each lab server's name, private IP and
# instance ID, so CloudTrail role sessions (named after the instance) map to hosts.
# data/ is gitignored: instance IDs stay out of Git.
set -euo pipefail
cd "$(dirname "$0")/.."
aws ec2 describe-instances --filters Name=tag:Project,Values=lab \
  --query 'Reservations[].Instances[].{name:Tags[?Key==`Name`]|[0].Value,ip:PrivateIpAddress,id:InstanceId}' --output json |
python3 -c '
import json, sys
hosts = [{"name": h["name"], "ips": [h["ip"]], "instance_id": h["id"],
          "aliases": ["ip-" + h["ip"].replace(".", "-")]} for h in json.load(sys.stdin)]
print(json.dumps({"internal_cidrs": ["10.20.0.0/16"], "hosts": hosts}, indent=2))' > data/inventory.json
echo "wrote data/inventory.json ($(grep -c instance_id data/inventory.json) hosts)"
