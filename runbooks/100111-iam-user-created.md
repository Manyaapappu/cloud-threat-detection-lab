# 100111: Persistence: IAM user or credential created

**MITRE ATT&CK:** T1136.003
**Rule:** `detections/wazuh/lab_rules.xml` id 100111

## What it means

This account uses IAM Identity Center (SSO) only. Nobody should create IAM users, login profiles or long-lived access keys, so any of these is a backdoor or a policy violation.

## Triage

1. Who created it (`aws.userIdentity.arn`), and what's the new user's name (`aws.requestParameters.userName`)?
2. Did the same identity attach policies or create access keys right after (rules 100112)?
3. List the user's keys and policies: `aws iam list-access-keys --user-name X`, `aws iam list-attached-user-policies --user-name X`.

## Containment

- Deactivate any access keys: `aws iam update-access-key --status Inactive`.
- Delete the login profile, detach policies, then delete the user once evidence is saved.

## Recovery and prevention

- Find how the creator got permission to do this, and remove that path.
- Prevent: SCP denying `iam:CreateUser`/`iam:CreateAccessKey` outside a break-glass role.
