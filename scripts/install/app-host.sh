#!/usr/bin/env bash
# lab-app: swap, Docker, OWASP Juice Shop (the target web app) and Zeek.
# Run after agent-base.sh. Safe to re-run.
set -euo pipefail
JUICE_SHOP_IMAGE=bkimminich/juice-shop:v20.5.0
ZEEK_PACKAGE=zeek-8.0
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq

# --- 2 GB swap so Juice Shop and Zeek fit in 4 GB of RAM
if ! swapon --show | grep -q /swapfile; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q /swapfile /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# --- Juice Shop in Docker, capped at 1 GB of memory
apt-get install -y -qq docker.io >/dev/null
systemctl enable --now docker >/dev/null
# Its HTTP access log (combined format) is written to the host for Wazuh.
install -d -o 65532 -g 65532 -m 0755 /var/log/juice-shop
if ! docker inspect -f '{{range .Mounts}}{{.Destination}}{{end}}' juice-shop 2>/dev/null | grep -q /juice-shop/logs; then
  docker rm -f juice-shop >/dev/null 2>&1 || true
  docker run -d --name juice-shop --restart unless-stopped \
    --memory=1g --memory-swap=2g \
    -v /var/log/juice-shop:/juice-shop/logs \
    --log-driver json-file --log-opt max-size=50m --log-opt max-file=3 \
    -p 3000:3000 "$JUICE_SHOP_IMAGE" >/dev/null
fi

# --- Zeek network monitor with JSON logs
echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' > /etc/apt/sources.list.d/zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor --yes -o /etc/apt/trusted.gpg.d/security_zeek.gpg
apt-get update -qq
apt-get install -y -qq "$ZEEK_PACKAGE" >/dev/null
iface=$(ip route show default | awk '{print $5; exit}')
sed -i "s/^interface=.*/interface=${iface}/" /opt/zeek/etc/node.cfg
grep -q 'json-logs' /opt/zeek/share/zeek/site/local.zeek || echo '@load policy/tuning/json-logs.zeek' >> /opt/zeek/share/zeek/site/local.zeek
/opt/zeek/bin/zeekctl deploy >/dev/null
echo '*/5 * * * * root /opt/zeek/bin/zeekctl cron' > /etc/cron.d/zeek

sleep 20
curl -fsS -o /dev/null -w "juice shop http %{http_code}\n" http://localhost:3000/ || echo "juice shop still starting"
/opt/zeek/bin/zeekctl status | tail -1
free -m | awk 'NR==2{print "memory used MB:", $3, "of", $2}'
