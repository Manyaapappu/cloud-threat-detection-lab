# Sigma rules

Each custom Wazuh rule in `detections/wazuh/lab_rules.xml` also exists here as a vendor-neutral [Sigma](https://sigmahq.io) rule,
so the same detection can run in Splunk, Elastic, Sentinel or any SIEM with a Sigma backend.

- `rules/`: the Sigma rules (13 rules + 2 correlation rules that count them for the burst detections).
- `splunk-lab-pipeline.yml`: maps this lab's log sources to Splunk indexes and the sourcetypes the official add-ons create.
- `splunk/`: the generated SPL. Regenerate with `make sigma` (validates with `sigma check --fail-on-issues` first).

Tools: sigma-cli 4.2.0, pySigma 2.5.0, pysigma-backend-splunk 3.3.0. MITRE tags follow ATT&CK v20.1, where
T1562.008 (Impair Defenses: Disable Cloud Logs) is now **T1685.002** under the new *Defense Impairment* tactic.
KQL was skipped: pysigma-backend-kusto 0.4.5 fails to import with pySigma 2.5.0.

## How the Sigma versions differ from the Wazuh rules

| Topic | Wazuh | Sigma / Splunk |
|---|---|---|
| Host commands | auditd `EXECVE` records (`a0`, `a1`, ...) | `process_creation` (Image, CommandLine), the standard Linux category; in Splunk this maps to Sysmon for Linux. The secret-read rule stays on auditd because it needs `auid` (the login session), which Sysmon doesn't record. |
| Bursts (100115, 100117) | `frequency` + `if_matched_sid` | Sigma 2 `event_count` correlation rules, grouped by `userIdentity.arn` |
| Postgres bulk read | regex on the raw syslog line | regex on the `statement` field |
| VPC Flow tuning (100150/151/153) | level-0 rules that silence noise | not needed: a SIEM search only returns what it asks for |

## Rules and their Splunk queries

### GuardDuty High Severity Finding

Wazuh `100100/100102` · Sigma `rules/guardduty_high_finding.yml` · T1552.005

```spl
index="aws" sourcetype="aws:cloudwatch:guardduty" "detail-type"="GuardDuty Finding" detail.severity>=7
```

### AWS Logging Changed or Disabled

Wazuh `100110` · Sigma `rules/aws_logging_changed.yml` · T1685.002

```spl
index="aws" sourcetype="aws:cloudtrail" (eventName IN ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs", "DeleteDetector", "UpdateDetector", "DisassociateFromAdministratorAccount"))
```

### IAM User or Long-Lived Credential Created in SSO-Only Account

Wazuh `100111` · Sigma `rules/aws_iam_user_created.yml` · T1136.003

```spl
index="aws" sourcetype="aws:cloudtrail" eventSource="iam.amazonaws.com" (eventName IN ("CreateUser", "CreateAccessKey", "CreateLoginProfile"))
```

### AdministratorAccess Policy Attached

Wazuh `100112` · Sigma `rules/aws_admin_policy_attached.yml` · T1098.003

```spl
index="aws" sourcetype="aws:cloudtrail" eventSource="iam.amazonaws.com" (eventName IN ("AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy")) requestParameters.policyArn="*/AdministratorAccess"
```

### S3 Bucket Policy Changed Outside Terraform

Wazuh `100113` · Sigma `rules/aws_bucket_policy_outside_terraform.yml` · T1537

```spl
index="aws" sourcetype="aws:cloudtrail" eventSource="s3.amazonaws.com" eventName="PutBucketPolicy" NOT userAgent="*Terraform/*"
```

### EC2 GetPasswordData Called

Wazuh `100114` · Sigma `rules/aws_getpassworddata.yml` · T1552

```spl
index="aws" sourcetype="aws:cloudtrail" eventSource="ec2.amazonaws.com" eventName="GetPasswordData"
```

### Burst of EC2 GetPasswordData Calls

Wazuh `100115` · Sigma `rules/aws_getpassworddata_burst.yml` · T1552

```spl
index="aws" sourcetype="aws:cloudtrail" eventSource="ec2.amazonaws.com" eventName="GetPasswordData"
| bin _time span=2m
| stats count as event_count by _time userIdentity.arn
| search event_count >= 5
```

### Lab Server Instance Role Denied

Wazuh `100116` · Sigma `rules/aws_server_role_denied.yml` · T1580

```spl
index="aws" sourcetype="aws:cloudtrail" (userIdentity.arn IN ("*:assumed-role/lab-server/*", "*:assumed-role/lab-wazuh/*")) (errorCode IN ("AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation"))
```

### Discovery With a Server Instance Role

Wazuh `100117` · Sigma `rules/aws_server_role_denied_burst.yml` · T1580

```spl
index="aws" sourcetype="aws:cloudtrail" (userIdentity.arn IN ("*:assumed-role/lab-server/*", "*:assumed-role/lab-wazuh/*")) (errorCode IN ("AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation"))
| bin _time span=5m
| stats count as event_count by _time userIdentity.arn
| search event_count >= 5
```

### Cloud Secret Read From Interactive Session

Wazuh `100120` · Sigma `rules/lnx_secret_read_interactive.yml` · T1552.005, T1555.006

```spl
index="linux" sourcetype="linux:audit" type="EXECVE" a0="aws" (a1 IN ("ssm", "secretsmanager")) (a2 IN ("get-parameter", "get-parameters", "get-secret-value")) NOT (auid IN (4294967295, -1, "unset"))
```

### Curl or Wget Uploading a File

Wazuh `100121` · Sigma `rules/lnx_curl_file_upload.yml` · T1041, T1048

```spl
index="linux" sourcetype="sysmon:linux" EventID=1 (Image IN ("*/curl", "*/wget")) (CommandLine IN ("*--data-binary*", "*--upload-file*", "* -T *", "* -F *", "*--post-file*"))
```

### Find Spawning a Shell as Root (GTFOBins)

Wazuh `100122` · Sigma `rules/lnx_find_exec_shell_root.yml` · T1548.003

```spl
index="linux" sourcetype="sysmon:linux" EventID=1 Image="*/find" CommandLine="* -exec *" User="root" (CommandLine IN ("*/bin/sh*", "*/bin/bash*", "*/bin/dash*", "*/bin/zsh*"))
```

### Bulk Read of Customers Table

Wazuh `100131` · Sigma `rules/postgres_bulk_customer_read.yml` · T1213, T1005

```spl
index="db" sourcetype="postgresql"
| rex field=statement "(?<statementMatch>(?i)^\\s*COPY\\s*(\\(\\s*SELECT\\s+\\*\\s+FROM\\s+customers|customers\\b))"
| eval statementCondition=if(isnotnull(statementMatch), "true", "false")
| rex field=statement "(?<statementMatch2>(?i)^\\s*SELECT\\s+\\*\\s+FROM\\s+customers\\s*;?\\s*$)"
| eval statementCondition2=if(isnotnull(statementMatch2), "true", "false")
| search (statementCondition="true" OR statementCondition2="true")
```

### App Host Connection on Port Outside Allowlist

Wazuh `100140` · Sigma `rules/zeek_app_unusual_port.yml` · T1041, T1571

```spl
index="zeek" sourcetype="bro:conn:json" id.orig_h="10.20.10.0/24" local_orig="true" NOT (id.resp_p IN (53, 67, 80, 123, 443, 1514, 1515, 5432))
```

### Internal Traffic Rejected by Security Group

Wazuh `100152` · Sigma `rules/aws_vpcflow_internal_reject.yml` · T1021

```spl
index="aws" sourcetype="aws:cloudwatchlogs:vpcflow" action="REJECT" src_ip="10.20.0.0/16" dest_ip="10.20.0.0/16"
```
