# Detection matrix

**Phase 4 result: 14 of 16 attack steps now raise an alert of level 7+ (was 5 of 16 in Phase 3).**
Attack runs: `attack-001` (before, stock Wazuh rules) and `attack-002` (after, `detections/wazuh/lab_rules.xml`).
Cloud detections are re-tested weekly by GitHub Actions: see [ci/latest.md](ci/latest.md).
"Detected" means a rule of level 7 or higher fired; level 3-6 alerts are counted as *Low only*, because nobody triages them.

| Technique | MITRE ATT&CK ID | Before (Phase 3) | After (Phase 4) | Source(s) that saw it | Rule fired | Time to detect | Severity | False positives in baseline |
|---|---|---|---|---|---|---|---|---|
| Stop a CloudTrail trail | T1562.008 | Low only | Yes | CloudTrail | 100110: Defense evasion: AWS logging changed (StopLogging) by arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/alice | 238s | level 12 | 0 in 1h |
| Create an admin IAM user | T1136.003 | Low only | Yes | CloudTrail | 100112: Privilege escalation: AdministratorAccess attached (AttachUserPolicy); 100111: Persistence: IAM user or credential created (CreateUser) in an SSO-only account | 475s | level 13 | 0 in 1h |
| Backdoor S3 bucket policy to outside acct | T1537 | Low only | Yes | CloudTrail | 100113: S3 bucket policy changed outside Terraform on stratus-red-team-bdbp-4f8ac96c | 403s | level 10 | 0 in 1h |
| Mass ec2:GetPasswordData (denied) | T1552 | Seen, no alert | Yes | CloudTrail | 100115: Credential access: burst of EC2 GetPasswordData calls (5+ in 2 minutes) | 333s | level 10 | 0 in 1h |
| Discovery API calls with instance role | T1580 | Low only | Yes | CloudTrail | 100117: Discovery: a server's instance role was denied 5+ API calls in 5 minutes | 555s | level 10 | 0 in 1h |
| Instance credentials used from outside AWS | T1552.005 | Seen, no alert | Low only | CloudTrail/GuardDuty | 100116: Lab server role denied: DescribeInstances | 478s | level 3 | 0 in 1h |
| Exploit Public-Facing App (probe) | T1190 | Yes | Yes | Juice Shop log | 31103: SQL injection attempt. | 47s | level 7 | 0 in 1h |
| SQL injection login bypass | T1190 | Seen, no alert | Seen, no alert | Juice Shop log | - | - | - | - |
| SQL injection UNION data dump | T1190 | Yes | Yes | Juice Shop log | 31103: SQL injection attempt. | 7s | level 7 | 0 in 1h |
| SSH password brute force | T1110.001 | Yes | Yes | auth log (journald) | 2502: syslog: User missed the password more than one time; 5763: sshd: brute force trying to get access to the system. Authentication failed. | 12s | level 10 | 0 in 1h |
| Valid account login + discovery | T1078, T1082 | Yes | Yes | auth log (journald) | 40112: Multiple authentication failures followed by a success. | 6s | level 12 | 0 in 1h |
| Sudo misconfiguration abuse (find) | T1548.003 | Low only | Yes | auth log/auditd | 100122: Privilege escalation: find spawning a root shell (GTFOBins) | 8s | level 12 | 0 in 1h |
| New sudo user + cron job | T1136.001, T1053.003 | Yes | Yes | auditd/auth log | 40501: Attacks followed by the addition of an user.; 5902: New user added to the system. | 7s | level 15 | 0 in 1h |
| Secret from Parameter Store via instance role | T1552.005, T1555 | Seen, no alert | Yes | CloudTrail/auditd | 100120: Credential access: secret read from an interactive session (auid 1001) | 8s | level 12 | 0 in 1h |
| Bulk read of customers table | T1213 | Seen, no alert | Yes | Postgres log | 100131: Collection: bulk read of the customers table | 6s | level 12 | 0 in 1h |
| Exfiltration over HTTP to attacker | T1041 | Seen, no alert | Yes | Zeek/auditd | 100140: App host connected to 10.20.20.138:8080, a port outside its allowlist; 100121: Exfiltration: curl uploading a file (auid 1001) | 7s | level 12 | 0 in 1h |

## Tuning: VPC Flow Logs (rules 80401/80402)

In the Phase 2 baselines, VPC Flow rules were about 65% of all alerts, mostly normal traffic and internet scanners
hitting the NAT's public IP. Rules 100150/100151 drop those to level 0 (still in the archive for hunting), and
100152 raises internal-to-internal rejects, which are rare and suggest lateral movement.

| Measure (per hour of normal traffic) | Before tuning | After tuning |
|---|---|---|
| All alerts | 4,786 | 556 |
| VPC Flow ACCEPT alerts (rule 80401) | 3,459 | 0 |
| VPC Flow REJECT alerts (rule 80402) | 1,294 | 0 |
| Alerts of level 7+ (what an analyst triages) | 0.0 | 1.0 |

Baselines: before = baseline-001, baseline-002 (3.0 h), after = baseline-003 (1.0 h).
The first version of 100152 fired on lab-data's blocked NTP traffic (about 500 times an hour: the security groups allow
only 80/443 out, so public NTP is blocked; time still syncs through Amazon's link-local time service). It was narrowed to
internal destinations, and a level-3 rule (100153) records blocked outbound traffic instead. The "after" numbers above
re-score baseline-003 with the narrowed rule, which is exact because the new rule matches a strict subset of the old one.
The one remaining level 7+ alert in that baseline is a delayed GuardDuty finding from the Phase 3 attack run.

## Remaining gaps

- **SQL injection login bypass** is still invisible: the payload is in the POST body, and neither Juice Shop's access log
  nor Zeek (which can't see localhost traffic) records bodies. Fix in production: WAF or ALB with request logging.
- **Stolen instance credentials (repeat)**: GuardDuty caught the first use in Phase 3 (severity 8, now mapped to a level-12
  alert by rule 100102). On the repeat it only updates the existing finding, which it publishes on a 15-minute cycle,
  so it fell outside this run's window. The CloudTrail side only shows low-level "role denied" alerts (100116).
- **Secret theft in CloudTrail** looks identical to the app's normal read; it is caught on the host instead (rule 100120,
  login session reading a secret). chainhunt (Phase 5) links the two.
