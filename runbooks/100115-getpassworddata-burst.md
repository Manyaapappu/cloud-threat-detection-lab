# 100115: Burst of EC2 GetPasswordData calls

**MITRE ATT&CK:** T1552
**Rule:** `detections/wazuh/lab_rules.xml` id 100115

## What it means

Something called GetPasswordData 5+ times in 2 minutes. That API returns Windows administrator passwords; scripts that harvest them call it across many instances.

## Triage

1. Which identity, which instance IDs, did any succeed (no `errorCode`)?
2. This lab has no Windows servers, so any call is unexpected.

## Containment

- Disable the calling identity's credentials.
- If any succeeded: rotate those Windows admin passwords.

## Recovery and prevention

- Remove `ec2:GetPasswordData` from roles that don't need it.
