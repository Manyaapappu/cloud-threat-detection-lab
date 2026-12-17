# Continuous detection test: latest run

**5 of 5 expected detections fired.** Run started 2026-12-17T19:58:33Z by `detection-tests` ([logs](https://github.com/Manyaapappu/cloud-threat-detection-lab/actions/runs/50143572624)).

Each technique is detonated with Stratus Red Team, cleaned up immediately, and the Wazuh indexer is polled
for the expected rule (up to 35 minutes; CloudTrail delivery plus the 5-minute S3 pull dominate).

| Technique | ATT&CK | Rule | Result | Time to detect | Level | Runbook |
|---|---|---|---|---|---|---|
| `aws.defense-evasion.cloudtrail-stop` | T1685.002 | 100110 | PASS | 1m 35s | 12 | [runbook](../../runbooks/100110-aws-logging-changed.md) |
| `aws.persistence.iam-create-admin-user` | T1136.003 | 100111 | PASS | 6m 11s | 10 | [runbook](../../runbooks/100111-iam-user-created.md) |
| `aws.persistence.iam-create-admin-user` | T1136.003 | 100112 | PASS | 6m 12s | 13 | [runbook](../../runbooks/100111-iam-user-created.md) |
| `aws.exfiltration.s3-backdoor-bucket-policy` | T1537 | 100113 | PASS | 1m 10s | 10 | [runbook](../../runbooks/100113-bucket-policy-outside-terraform.md) |
| `aws.credential-access.ec2-get-password-data` | T1552 | 100115 | PASS | 0m 51s | 10 | [runbook](../../runbooks/100115-getpassworddata-burst.md) |

History of every run: [history.csv](history.csv).
