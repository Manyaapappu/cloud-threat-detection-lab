# 100121: Exfiltration: curl/wget uploading a file

**MITRE ATT&CK:** T1041, T1048
**Rule:** `detections/wazuh/lab_rules.xml` id 100121

## What it means

`curl` or `wget` was run with an upload flag (`--data-binary @file`, `-T`, `-F`). Servers in this lab never upload files with curl.

## Triage

1. What file, to where (the URL in the command)? Is the destination ours?
2. Who ran it (auid, uid) and what ran just before (bulk read 100131? secret read 100120?).
3. Zeek `conn.log`/`http.log` for the destination: how many bytes left?

## Containment

- Block the destination (security group / NACL).
- Isolate the host; preserve the file if it still exists.

## Recovery and prevention

- Work out what data left and whether it's notifiable.
- Restrict egress: app hosts only to known ports and hosts (rule 100140 shows the allowlist).
