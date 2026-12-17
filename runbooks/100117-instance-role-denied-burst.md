# 100117: Discovery with a server's role

**MITRE ATT&CK:** T1580
**Rule:** `detections/wazuh/lab_rules.xml` id 100117

## What it means

A server's instance role was denied 5+ API calls in 5 minutes. Real apps call the same few APIs every time; a burst of different denied calls (ListUsers, ListRoles, DescribeSnapshots) is someone exploring with stolen credentials.

## Triage

1. Which role/instance (`aws.userIdentity.arn` ends with the instance ID)?
2. Source IP: the NAT's IP means the calls came from the server itself; any other IP means the credentials were taken off the server (check GuardDuty, rule 100100).
3. On the server: who was logged in, what ran? (auditd, osquery `processes`, rule 100122).

## Containment

- If the source IP isn't ours: revoke role sessions (Deny with `aws:TokenIssueTime` condition) right away.
- Isolate the instance: swap its security group for a deny-all one; keep it running for forensics.

## Recovery and prevention

- Rebuild the server from a clean image; find the initial access path.
