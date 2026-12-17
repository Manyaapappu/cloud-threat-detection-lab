# 100152: Internal traffic rejected by a security group

**MITRE ATT&CK:** T1021
**Rule:** `detections/wazuh/lab_rules.xml` id 100152

## What it means

One lab server tried to reach another on a port the security groups don't allow. That's rare in normal operation and typical of lateral movement or scanning from a compromised host.

## Triage

1. Source and destination (`aws.srcaddr`, `aws.dstaddr`, `aws.dstport`). How many ports was it tried on?
2. What ran on the source host at that time?

## Containment

- If it's a scan from a compromised host, isolate the source.

## Recovery and prevention

- Note: internet scanner noise (REJECTs from outside 10.20.0.0/16) is silenced by rule 100151 and only kept in the archive.
