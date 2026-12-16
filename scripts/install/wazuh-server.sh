#!/usr/bin/env bash
# Install Wazuh 4.14 all-in-one (manager, indexer, dashboard) on lab-wazuh.
# Needs: LOGS_BUCKET, GUARDDUTY_LOG_GROUP, AWS_REGION. Safe to re-run.
set -euo pipefail
WAZUH_MINOR=4.14
export DEBIAN_FRONTEND=noninteractive
: "${LOGS_BUCKET:?}" "${GUARDDUTY_LOG_GROUP:?}" "${AWS_REGION:?}"

cd /root
if ! systemctl is-active --quiet wazuh-manager; then
  curl -fsSO "https://packages.wazuh.com/${WAZUH_MINOR}/wazuh-install.sh"
  bash wazuh-install.sh -a > /root/wazuh-install.log 2>&1 || { tail -40 /root/wazuh-install.log; exit 1; }
  tail -8 /root/wazuh-install.log | grep -v -i password || true
fi

# Keep the generated passwords in Parameter Store (encrypted), not on disk.
if [[ -f wazuh-install-files.tar ]]; then
  apt-get install -y -qq awscli >/dev/null 2>&1 || snap install aws-cli --classic >/dev/null
  pwfile=$(tar -xOf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt)
  admin=$(awk "/indexer_username: 'admin'/{getline; print}" <<<"$pwfile" | sed -E "s/.*'(.*)'.*/\1/")
  aws ssm put-parameter --region "$AWS_REGION" --name /lab/wazuh/admin-password --type SecureString --overwrite --value "$admin" >/dev/null
  aws ssm put-parameter --region "$AWS_REGION" --name /lab/wazuh/all-passwords --type SecureString --overwrite --tier Standard --value "$pwfile" >/dev/null
  shred -u wazuh-install-files.tar
  echo "passwords stored in Parameter Store and install tarball shredded"
fi

# Python library the AWS module uses (Ubuntu package, no pip needed).
apt-get install -y -qq python3-boto3 >/dev/null

conf=/var/ossec/etc/ossec.conf
[[ -f $conf.orig ]] || cp $conf $conf.orig
# Archive every event as JSON: the raw input for chainhunt.
sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' $conf

# AWS logs. The server's IAM role supplies credentials, so no keys anywhere.
if ! grep -q 'name="aws-s3"' $conf; then
  block=$(cat <<X
  <wodle name="aws-s3">
    <disabled>no</disabled>
    <interval>5m</interval>
    <run_on_start>yes</run_on_start>
    <skip_on_error>yes</skip_on_error>
    <bucket type="cloudtrail">
      <name>${LOGS_BUCKET}</name>
      <path>cloudtrail</path>
    </bucket>
    <bucket type="vpcflow">
      <name>${LOGS_BUCKET}</name>
      <path>vpc-flow-logs</path>
      <regions>${AWS_REGION}</regions>
    </bucket>
    <service type="cloudwatchlogs">
      <aws_log_groups>${GUARDDUTY_LOG_GROUP}</aws_log_groups>
      <regions>${AWS_REGION}</regions>
    </service>
  </wodle>
X
)
  python3 - "$conf" "$block" <<'P'
import sys; p, b = sys.argv[1], sys.argv[2]
s = open(p).read(); i = s.rfind('</ossec_config>')
open(p, 'w').write(s[:i] + b + '\n' + s[i:])
P
fi

# What every agent collects, managed centrally from here.
cat > /var/ossec/etc/shared/default/agent.conf <<'X'
<agent_config>
  <!-- auditd: every command run (execve) and changes to key files -->
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
  <!-- osquery scheduled query results -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/osquery/osqueryd.results.log</location>
    <label key="@source">osquery</label>
  </localfile>
  <!-- Zeek network logs (app host only; ignored where absent) -->
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/conn.log</location>
    <label key="@source">zeek</label>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/dns.log</location>
    <label key="@source">zeek</label>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/http.log</location>
    <label key="@source">zeek</label>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/ssl.log</location>
    <label key="@source">zeek</label>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/notice.log</location>
    <label key="@source">zeek</label>
  </localfile>
  <!-- Juice Shop HTTP access log (one file per day) -->
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/juice-shop/access.log.%Y-%m-%d</location>
  </localfile>
  <!-- Juice Shop container output -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/docker/containers/*/*-json.log</location>
    <label key="@source">juiceshop</label>
  </localfile>
  <!-- Postgres (data host only) -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/postgresql/postgresql-16-main.log</location>
  </localfile>
</agent_config>
X
chown wazuh:wazuh /var/ossec/etc/shared/default/agent.conf
/var/ossec/bin/verify-agent-conf
systemctl daemon-reload
systemctl restart wazuh-manager
sleep 5
/var/ossec/bin/wazuh-control status | grep -E 'wazuh-(analysisd|remoted|authd|modulesd)' || true  # status exits 1 because clusterd is off
echo "Wazuh ready: $(/var/ossec/bin/wazuh-control info 2>/dev/null | grep -o 'v[0-9][0-9.]*' | head -1)"
