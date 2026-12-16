#!/usr/bin/env bash
# lab-data: Postgres 16 with a fake "sensitive" customers table.
# Run after agent-base.sh. Safe to re-run. All data is fake.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
APP_SUBNET=10.20.10.0/24

if ! swapon --show | grep -q /swapfile; then
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q /swapfile /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

apt-get install -y -qq postgresql-16 >/dev/null
my_ip=$(hostname -I | awk '{print $1}')
conf=/etc/postgresql/16/main/conf.d/lab.conf
cat > $conf <<X
listen_addresses = 'localhost,${my_ip}'
ssl = on
password_encryption = scram-sha-256
log_connections = on
log_disconnections = on
log_statement = 'all'          # lab only: every query is evidence for detections
log_line_prefix = '%m [%p] %q%u@%d %h '
X
hba=/etc/postgresql/16/main/pg_hba.conf
grep -q "$APP_SUBNET" $hba || echo "hostssl corp app_user ${APP_SUBNET} scram-sha-256" >> $hba

# The password comes from Parameter Store (encrypted), never from a file in Git.
pw=$(aws ssm get-parameter --region "${AWS_REGION:-us-west-2}" --name /lab/postgres/app-password \
  --with-decryption --query Parameter.Value --output text)
systemctl restart postgresql

sudo -u postgres psql -q -v ON_ERROR_STOP=1 -v pw="$pw" <<'SQL'
SELECT 'CREATE DATABASE corp' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'corp')\gexec
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_user') THEN CREATE ROLE app_user LOGIN; END IF;
END $$;
ALTER ROLE app_user PASSWORD :'pw';
SQL
sudo -u postgres psql -q -d corp -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE IF NOT EXISTS customers (
  id          serial PRIMARY KEY,
  full_name   text NOT NULL,
  email       text NOT NULL,
  ssn_fake    text NOT NULL,   -- 9xx prefix: never a valid US SSN
  card_last4  char(4) NOT NULL,
  balance_usd numeric(10,2) NOT NULL
);
INSERT INTO customers (full_name, email, ssn_fake, card_last4, balance_usd)
SELECT 'Test Customer ' || g, 'customer' || g || '@example.com',
       '9' || lpad((g % 100)::text, 2, '0') || '-55-' || lpad(g::text, 4, '0'),
       lpad((g * 37 % 10000)::text, 4, '0'), round((g * 13.37)::numeric % 50000, 2)
FROM generate_series(1, 500) g
WHERE NOT EXISTS (SELECT 1 FROM customers);
GRANT SELECT ON customers TO app_user;
SQL
echo "customers rows: $(sudo -u postgres psql -tA -d corp -c 'SELECT count(*) FROM customers')"
ss -ltn | grep 5432
