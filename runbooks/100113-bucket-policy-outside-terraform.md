# 100113: S3 bucket policy changed outside Terraform

**MITRE ATT&CK:** T1537
**Rule:** `detections/wazuh/lab_rules.xml` id 100113

## What it means

Bucket policies here are managed as code. A change from any other tool is either drift or an attacker opening a bucket to their own account.

## Triage

1. Read the new policy: `aws s3api get-bucket-policy --bucket <name>`. Any principal from another account? Any `"*"`?
2. Who changed it, from which IP and tool (`aws.userAgent`)?
3. Was data read afterwards? (Needs S3 data events, off in this lab: a known gap.)

## Containment

- Restore the intended policy with `make apply`, or delete the bad statement.
- If an outside account was granted access, assume the data was copied.

## Recovery and prevention

- Turn on S3 data events for sensitive buckets.
- Prevent: S3 Block Public Access + an SCP limiting `s3:PutBucketPolicy`.
