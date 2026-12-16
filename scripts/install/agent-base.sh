#!/usr/bin/env bash
# Shared setup for monitored hosts: auditd, osquery and the Wazuh agent.
# Needs: WAZUH_MANAGER_IP, AGENT_NAME. Safe to re-run.
set -euo pipefail
WAZUH_AGENT_VERSION=4.14.11-1
OSQUERY_VERSION=5.24.1-1.linux
export DEBIAN_FRONTEND=noninteractive
: "${WAZUH_MANAGER_IP:?}" "${AGENT_NAME:?}"

apt-get update -qq
apt-get install -y -qq auditd gnupg curl postgresql-client >/dev/null
command -v aws >/dev/null || snap install aws-cli --classic >/dev/null

# --- auditd: record every program started, and changes to sensitive files
cat > /etc/audit/rules.d/lab.rules <<'X'
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b32 -S execve -k exec
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /root/.ssh/ -p wa -k ssh_keys
-w /etc/crontab -p wa -k persistence
-w /etc/cron.d/ -p wa -k persistence
-w /var/spool/cron/ -p wa -k persistence
-w /etc/systemd/system/ -p wa -k persistence
X
augenrules --load >/dev/null
systemctl enable --now auditd >/dev/null

# --- osquery: periodic snapshots of processes, ports, users and persistence
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkg.osquery.io/deb/pubkey.gpg -o /etc/apt/keyrings/osquery.asc
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/osquery.asc] https://pkg.osquery.io/deb deb main" > /etc/apt/sources.list.d/osquery.list
apt-get update -qq
apt-get install -y -qq "osquery=${OSQUERY_VERSION}" >/dev/null
apt-mark hold osquery >/dev/null
cat > /etc/osquery/osquery.conf <<'X'
{
  "options": {
    "host_identifier": "hostname",
    "logger_path": "/var/log/osquery",
    "schedule_splay_percent": 10,
    "utc": true
  },
  "schedule": {
    "processes":       {"query": "SELECT pid, parent, uid, name, path, cmdline FROM processes;", "interval": 300},
    "listening_ports": {"query": "SELECT p.name, l.pid, l.port, l.protocol, l.address FROM listening_ports l LEFT JOIN processes p USING (pid);", "interval": 300},
    "users":           {"query": "SELECT uid, gid, username, shell, directory FROM users;", "interval": 3600},
    "authorized_keys": {"query": "SELECT u.username, k.key_file, k.key FROM users u JOIN authorized_keys k USING (uid);", "interval": 600},
    "crontab":         {"query": "SELECT * FROM crontab;", "interval": 600},
    "systemd_units":   {"query": "SELECT id, active_state, sub_state, fragment_path FROM systemd_units WHERE active_state = 'active';", "interval": 3600},
    "suid_binaries":   {"query": "SELECT path, username, permissions FROM suid_bin;", "interval": 3600},
    "kernel_modules":  {"query": "SELECT name, status FROM kernel_modules;", "interval": 3600},
    "docker_containers": {"query": "SELECT id, name, image, state FROM docker_containers;", "interval": 600}
  }
}
X
systemctl enable --now osqueryd >/dev/null
systemctl restart osqueryd

# --- Wazuh agent, pinned to the manager's version
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  WAZUH_MANAGER="$WAZUH_MANAGER_IP" WAZUH_AGENT_NAME="$AGENT_NAME" \
    apt-get install -y -qq "wazuh-agent=${WAZUH_AGENT_VERSION}" >/dev/null
fi
apt-mark hold wazuh-agent >/dev/null
systemctl daemon-reload
systemctl enable --now wazuh-agent >/dev/null
sleep 10
grep -E "Connected to the server|ERROR" /var/ossec/logs/ossec.log | tail -3 || echo "agent not connected yet (manager may still be installing)"
echo "base agent setup done on ${AGENT_NAME}"
