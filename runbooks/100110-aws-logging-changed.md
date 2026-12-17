# 100110: Defense evasion: AWS logging changed

**MITRE ATT&CK:** T1685.002 (was T1562.008 before ATT&CK v19)
**Rule:** `detections/wazuh/lab_rules.xml` id 100110

## What it means

Someone stopped, deleted or narrowed CloudTrail, VPC Flow Logs or GuardDuty. Attackers do this first so the rest of their actions go unrecorded.

## Triage

1. Who did it? Check `aws.userIdentity.arn` and `aws.sourceIPAddress`. Is it a person on the team, Terraform, or a server role?
2. Was it planned? Look for a matching Terraform change or ticket. Terraform's user agent contains `Terraform/`.
3. Is logging still on? `aws cloudtrail get-trail-status --name lab-trail`, `aws guardduty list-detectors`.
4. What else did the same identity do in the last hour? Search CloudTrail by that ARN and access key.

## Containment

- Turn logging back on immediately: `aws cloudtrail start-logging --name <trail>`.
- If the identity isn't expected: disable its keys / revoke its sessions (IAM role: attach an explicit Deny with `aws:TokenIssueTime` condition).

## Recovery and prevention

- Re-apply Terraform (`make apply`) to restore the intended logging config.
- Treat the gap as blind time: review Flow Logs and host logs for that window.
- Prevent: an SCP that denies `cloudtrail:StopLogging`/`DeleteTrail` except for a break-glass role.
