# 100100: GuardDuty HIGH finding

**MITRE ATT&CK:** varies (finding type)
**Rule:** `detections/wazuh/lab_rules.xml` id 100100

## What it means

AWS GuardDuty raised a finding of severity 7 or above. In this lab the important one is `InstanceCredentialExfiltration.OutsideAWS`: a server's temporary credentials were used from an IP outside AWS.

## Triage

1. Read the finding in the GuardDuty console (finding ID in `detail.id`).
2. For credential exfiltration: which instance, which IP used them, what API calls (CloudTrail by access key ID `detail.resource.accessKeyDetails.accessKeyId`).

## Containment

- Revoke the role's active sessions (Deny with `aws:TokenIssueTime` older than now).
- Isolate the instance (deny-all security group).

## Recovery and prevention

- Find how the credentials were stolen (SSRF? shell on the server?). IMDSv2 is required here, which blocks simple SSRF, so suspect a shell.
- Rebuild the instance; archive the finding with notes.
