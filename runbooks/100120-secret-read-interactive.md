# 100120: Secret read from an interactive session

**MITRE ATT&CK:** T1552.005, T1555
**Rule:** `detections/wazuh/lab_rules.xml` id 100120

## What it means

A person's login session (auditd `auid` set) read a secret from Parameter Store or Secrets Manager. Services do this with no login session; people normally don't.

## Triage

1. Which user (`audit.auid` → `getent passwd <auid>`), which secret, from which shell?
2. What led up to it? Look for sudo (5402), `find -exec` (100122), brute force (5763) on the same host in the previous 30 minutes.
3. CloudTrail: the matching `GetParameter` call by the server role.

## Containment

- Rotate the secret now (for Postgres: `ALTER ROLE app_user PASSWORD ...` + update Parameter Store).
- Kill the session: `pkill -u <user>`; lock the account.

## Recovery and prevention

- Remove the access path (weak password, sudo rule).
- Narrow the role so only the app's service user can read it (tie to a separate role or use a VPC endpoint policy).
