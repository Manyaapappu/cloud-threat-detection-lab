#!/usr/bin/env bash
# Runs ON lab-data after an attack run.
set -uo pipefail
systemctl stop lab-c2 2>/dev/null
echo "loot files received: $(ls /root/attacker/loot-* 2>/dev/null | wc -l)"
shred -u /root/attacker/loot-* 2>/dev/null; rm -rf /root/attacker
echo "lab-data cleaned"
