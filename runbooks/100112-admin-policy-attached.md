# 100112: Privilege escalation: AdministratorAccess attached

**MITRE ATT&CK:** T1098.003
**Rule:** `detections/wazuh/lab_rules.xml` id 100112

## What it means

Full admin rights were given to a user or role. Combined with 100111 this is the classic "create backdoor admin" move.

## Triage

1. Which principal received it (`aws.requestParameters.userName`/`roleName`)?
2. Who granted it, from where, and was there a change request?
3. What did the new admin do since? Search CloudTrail by that principal.

## Containment

- Detach the policy: `aws iam detach-user-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess`.
- Disable the principal's credentials.

## Recovery and prevention

- Review all IAM changes in the same session. Re-apply Terraform for roles it manages.
- Prevent: permission boundaries; alert on any admin grant (this rule).
