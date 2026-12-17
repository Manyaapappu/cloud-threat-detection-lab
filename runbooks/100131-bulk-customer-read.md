# 100131: Collection: bulk read of the customers table

**MITRE ATT&CK:** T1213, T1005
**Rule:** `detections/wazuh/lab_rules.xml` id 100131

## What it means

Someone read the entire customers table (`SELECT *` with no filter, or `COPY`). The application only reads one customer at a time.

## Triage

1. Which DB user and client IP (in the log line)?
2. Was it followed by an upload (100121) or an odd connection (100140) from that client?
3. How many rows? (500 in this lab; check `pg_stat_statements` in real systems.)

## Containment

- Rotate the DB user's password; block the client IP in `pg_hba.conf`.

## Recovery and prevention

- Treat it as a possible breach of customer data.
- Least privilege: give the app a view or function that returns one row, not SELECT on the table.
