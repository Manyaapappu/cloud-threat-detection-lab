# 100140: App host connected to a port outside its allowlist

**MITRE ATT&CK:** T1041, T1571
**Rule:** `detections/wazuh/lab_rules.xml` id 100140

## What it means

Zeek saw the app server open a connection to a port it never uses (allowlist: DNS, DHCP, HTTP/S, NTP, Wazuh, Postgres). Common causes: data exfiltration, a reverse shell, or command-and-control.

## Triage

1. Destination IP and port (`id.resp_h`, `id.resp_p`), bytes sent (`orig_bytes`).
2. Which process? osquery `listening_ports`/`processes`, auditd `exec` events around that time.

## Containment

- Block the destination; isolate the host if a shell or beacon is suspected.

## Recovery and prevention

- If legitimate, add the port to the allowlist in rule 100140 with a comment saying why.
