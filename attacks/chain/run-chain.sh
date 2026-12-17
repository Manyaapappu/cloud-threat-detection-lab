#!/usr/bin/env bash
# Full multi-stage attack chain: lab-data attacks lab-app, then steals customer data.
# Usage: RUN_ID=attack-chain-001 attacks/chain/run-chain.sh
# Needs enable_attack_paths = true in terraform.tfvars and `make apply`.
source "$(dirname "$0")/../lib.sh"
guard_sandbox
ips=$(terraform -chdir="$LAB_ROOT/terraform/envs/sandbox" output -json private_ips)
app_ip=$(jq -r .app <<<"$ips"); data_ip=$(jq -r .data <<<"$ips")
# Generated per run, never stored: the weak password the brute force will find.
weak="Winter$(( RANDOM % 90 + 10 ))!"

echo "== setting up victim and attacker (before the run window)"
"$LAB_ROOT/scripts/ssm-run.sh" app "$LAB_ROOT/attacks/setup/victim-app.sh" WEAK_PASSWORD="$weak" | tail -2
"$LAB_ROOT/scripts/ssm-run.sh" data "$LAB_ROOT/attacks/setup/attacker-data.sh" WEAK_PASSWORD="$weak" | tail -2
sleep 120  # let setup noise settle before the attack starts

echo "== attack chain"
out=$(mktemp); trap 'rm -f "$out"' EXIT
SSM_TIMEOUT=3600 "$LAB_ROOT/scripts/ssm-run.sh" data "$LAB_ROOT/attacks/chain/on-attacker.sh" APP_IP="$app_ip" DATA_IP="$data_ip" | tee "$out" | grep -v '^MARK'

# Turn MARK lines into labels (written for macOS bash 3.2: no associative arrays).
meta() { case "$1" in
  sqli_probe)          echo "Exploit Public-Facing App (probe),T1190,initial-access,lab-data,lab-app:juice-shop,juiceshop|zeek" ;;
  sqli_login_bypass)   echo "SQL injection login bypass,T1190,initial-access,lab-data,lab-app:juice-shop,juiceshop" ;;
  sqli_union_dump)     echo "SQL injection UNION data dump,T1190,collection,lab-data,lab-app:juice-shop,juiceshop" ;;
  ssh_bruteforce)      echo "SSH password brute force,T1110.001,credential-access,lab-data,lab-app:sshd,auth|flow" ;;
  ssh_login_recon)     echo "Valid account login + discovery,T1078;T1082,initial-access,lab-data,lab-app:deploy,auth|auditd" ;;
  sudo_privesc)        echo "Sudo misconfiguration abuse (find),T1548.003,privilege-escalation,lab-app:deploy,lab-app:root,auditd|auth" ;;
  persistence)         echo "New sudo user + cron job,T1136.001;T1053.003,persistence,lab-app:root,lab-app,auditd|osquery" ;;
  steal_db_secret)     echo "Secret from Parameter Store via instance role,T1552.005;T1555,credential-access,lab-app:root,aws:ssm,cloudtrail|auditd" ;;
  bulk_read_customers) echo "Bulk read of customers table,T1213,collection,lab-app:root,lab-data:postgres,postgres|zeek" ;;
  exfil_http)          echo "Exfiltration over HTTP to attacker,T1041,exfiltration,lab-app:root,lab-data:8080,zeek|flow|auditd" ;;
esac; }
while read -r _ step edge ts; do
  if [[ $edge == start ]]; then printf -v "start_$step" %s "$ts"; else
    sv="start_$step"
    IFS=, read -r tech mitre tactic actor target sources <<<"$(meta "$step")"
    label chain-1 "$step" "$tech" "$mitre" "$tactic" "$actor" "$target" "${!sv}" "$ts" "$sources"
  fi
done < <(grep '^MARK' "$out")
echo "labels: $LABELS"
