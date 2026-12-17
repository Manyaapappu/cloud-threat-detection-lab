# 100122: Privilege escalation: find spawning a root shell

**MITRE ATT&CK:** T1548.003
**Rule:** `detections/wazuh/lab_rules.xml` id 100122

## What it means

`find ... -exec /bin/bash` ran as root. This is a well-known way to turn a `sudo find` permission into a full root shell (GTFOBins).

## Triage

1. Which user ran sudo (rule 5402 on the same host)?
2. What did the root shell run next? Follow auditd `exec` events with the same `ses`/`auid`.

## Containment

- Remove the sudoers line that allows `find`; kill the user's sessions; lock the account.

## Recovery and prevention

- Audit sudoers for other GTFOBins binaries (find, vim, less, awk, tar, ...).
- Check for persistence (new users, cron, systemd units — rule 2947, auditd key `persistence`).
