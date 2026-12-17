#!/usr/bin/env bash
# Runs ON lab-app after an attack run: removes the planted weaknesses and
# everything the attack left behind.
set -uo pipefail
rm -f /etc/ssh/sshd_config.d/90-lab-weak.conf /etc/sudoers.d/90-lab-deploy /etc/cron.d/sysupdate
systemctl reload ssh
pkill -u deploy; pkill -u sysupdate
userdel -r deploy 2>/dev/null; userdel -r sysupdate 2>/dev/null
rm -f /tmp/.c.csv
echo "lab-app cleaned"
