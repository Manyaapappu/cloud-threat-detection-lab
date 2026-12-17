# Runbooks

One per custom alert. Each covers what it means, triage, containment and recovery.

| Rule | Alert | MITRE |
|---|---|---|
| [100110](100110-aws-logging-changed.md) | Defense evasion: AWS logging changed | T1562.008 |
| [100111](100111-iam-user-created.md) | Persistence: IAM user or credential created | T1136.003 |
| [100112](100112-admin-policy-attached.md) | Privilege escalation: AdministratorAccess attached | T1098.003 |
| [100113](100113-bucket-policy-outside-terraform.md) | S3 bucket policy changed outside Terraform | T1537 |
| [100115](100115-getpassworddata-burst.md) | Burst of EC2 GetPasswordData calls | T1552 |
| [100117](100117-instance-role-denied-burst.md) | Discovery with a server's role | T1580 |
| [100100](100100-guardduty-high.md) | GuardDuty HIGH finding | varies (finding type) |
| [100120](100120-secret-read-interactive.md) | Secret read from an interactive session | T1552.005, T1555 |
| [100121](100121-file-upload-curl.md) | Exfiltration: curl/wget uploading a file | T1041, T1048 |
| [100122](100122-find-root-shell.md) | Privilege escalation: find spawning a root shell | T1548.003 |
| [100131](100131-bulk-customer-read.md) | Collection: bulk read of the customers table | T1213, T1005 |
| [100140](100140-app-unusual-port.md) | App host connected to a port outside its allowlist | T1041, T1571 |
| [100152](100152-internal-traffic-rejected.md) | Internal traffic rejected by a security group | T1021 |
