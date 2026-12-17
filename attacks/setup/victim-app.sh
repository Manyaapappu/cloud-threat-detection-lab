#!/usr/bin/env bash
# Runs ON lab-app before an attack run. Plants deliberate weaknesses that the
# host attack chain exploits. Undo with teardown-app.sh. LAB USE ONLY.
set -euo pipefail
: "${WEAK_PASSWORD:?}"
# 1. A "deploy" account with a guessable password, allowed to log in by password.
id deploy >/dev/null 2>&1 || useradd -m -s /bin/bash deploy
echo "deploy:${WEAK_PASSWORD}" | chpasswd
cat > /etc/ssh/sshd_config.d/90-lab-weak.conf <<'X'
# LAB ONLY: password login for the deliberately weak deploy account
Match User deploy
    PasswordAuthentication yes
X
# 2. A sudo misconfiguration: find can run any command as root (GTFOBins).
echo 'deploy ALL=(root) NOPASSWD: /usr/bin/find' > /etc/sudoers.d/90-lab-deploy
chmod 440 /etc/sudoers.d/90-lab-deploy && visudo -cf /etc/sudoers.d/90-lab-deploy >/dev/null
systemctl try-reload-or-restart ssh  # Ubuntu 24.04 starts sshd on demand (ssh.socket)
echo "victim ready: deploy account, password SSH, sudo find"
