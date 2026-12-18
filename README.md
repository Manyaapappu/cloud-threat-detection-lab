# Cloud Threat Detection Lab

A small AWS environment that I attack and then detect, end to end. The infrastructure is in Terraform; detection runs on Wazuh, fed by host and cloud logs. The attacks are real techniques run against my own sandbox account. On top of that sits **chainhunt**, a Python tool that groups the resulting alerts into attack chains.

Results:
- **14 of 16** attack steps raise a high-severity alert. Before tuning, it was 5 of 16.
- Normal traffic went from **4,786 alerts an hour to 556**.
- chainhunt turns one attack's alerts into **1 chain** (399 alerts after tuning, 7,083 before), with **0 false chains** on normal traffic.
- A GitHub Actions job re-runs the cloud attacks and checks that the alerts still fire. The first CI run passed 5/5.

![Before and after tuning](images/tuning-results.png)

## Architecture

```mermaid
flowchart LR
  subgraph aws["AWS sandbox account (us-west-2)"]
    CT["CloudTrail"] --> S3[("log bucket")]
    FL["VPC Flow Logs"] --> S3
    GD["GuardDuty"] --> CW["CloudWatch Logs"]
    PS["SSM Parameter Store"]
    subgraph vpc["VPC 10.20.0.0/16 (private subnets, NAT instance, ALB)"]
      APP["lab-app<br/>Juice Shop, Zeek, auditd, osquery"]
      DATA["lab-data<br/>Postgres 16, auditd, osquery"]
      WZ["lab-wazuh<br/>manager + indexer + dashboard"]
    end
  end
  APP -- agent --> WZ
  DATA -- agent --> WZ
  S3 -- aws-s3 module --> WZ
  CW -- cloudwatchlogs module --> WZ
  WZ -- export-run.sh --> RUNS["data/runs/&lt;run&gt;<br/>alerts + raw events + labels"]
  RUNS --> CH["chainhunt"]
```

| Layer | What | Where |
|---|---|---|
| Infrastructure | VPC, NAT instance, 3 EC2 hosts, ALB, logging, GuardDuty, nightly auto-stop, GitHub OIDC role | `terraform/` |
| Telemetry | Wazuh agents, auditd, osquery, Zeek, Postgres statement logs, CloudTrail, VPC Flow Logs, GuardDuty | `scripts/install/` |
| Attacks | 6 cloud techniques (Stratus Red Team + instance-role abuse), and a 10-step host chain: SQLi, then SSH brute force, sudo privesc, persistence, secret theft, DB dump, exfil | `attacks/` |
| Detections | Custom Wazuh rules 100100–100153 with logtest cases; the same logic as Sigma rules, converted to Splunk | `detections/` |
| Response | One runbook per custom rule | `runbooks/` |
| Correlation | chainhunt: normalize, then baseline rarity, entity linking, scoring and ATT&CK mapping | `chainhunt/` |
| Results | Detection matrix (before/after), chainhunt evaluation, CI history, incident report | `results/`, `reports/` |

## Results

![chainhunt timeline of the attack chain](images/chainhunt-timeline.png)


- [Detection matrix](results/detection-matrix.md): every attack step, the source that saw it, the rule, time to detect, and before vs. after tuning.
- [chainhunt evaluation](results/chainhunt-evaluation.md): recall, precision and alert reduction against labelled attack runs.
- [Incident report IR-2026-001](reports/IR-2026-001-attack-002.md): timeline, root cause, gaps and response for one full attack run.
- [Latest CI detection test](results/ci/latest.md)
- [Threat model for the lab itself](threat-model.md)

Known gaps:
- A SQL injection login bypass is not alerted, because the payload is in the POST body and isn't logged.
- Stolen instance credentials used outside AWS only get a low-severity alert.
- Cloud detections take 4–9 minutes, because of CloudTrail delivery plus the S3 polling interval.

## Running it

You need: an AWS account used only for this, with IAM Identity Center; AWS CLI v2; Terraform ≥ 1.9; `uv`; and Stratus Red Team for the cloud attacks.

```bash
aws sso login --profile lab-sandbox
make bootstrap && make init      # once: state bucket + backend
make plan && make apply          # build the lab (about $19/month if left on all day; it stops itself at 11 pm PT)
make baselines                   # record normal traffic
attacks/cloud/run-cloud.sh       # cloud techniques
attacks/chain/run-chain.sh       # host attack chain
scripts/export-run.sh <run-id> attack <start-utc> <end-utc>
stratus cleanup --all && make stop
```

The analysis runs offline on exported data:

```bash
make chainhunt-venv chainhunt-test
scripts/make-inventory.sh
make chainhunt-eval
make venv sigma                  # validate Sigma rules and convert them to SPL
```

`make help` lists everything else.

## Security notes

- Everything runs in a dedicated sandbox account. Attacks only target resources in it.
- There are no long-lived AWS keys. Locally I sign in with IAM Identity Center; GitHub Actions uses OIDC, with the trust scoped to this repo's `main` branch.
- A pre-commit hook runs gitleaks, checkov and tflint. Committed log samples are sanitized: documentation IPs and AWS's example account ID.
- The customer data is synthetic: SSNs use the 9xx prefix, which is never issued.

## Things that broke

- Wazuh event IDs aren't unique, so deduplicating on them quietly dropped two-thirds of the events. I now dedupe on ID plus the raw log.
- One VPC Flow rule fired about 500 times an hour on normal NTP traffic. I narrowed it to internal-to-internal traffic only.
- The first CI run showed a 4-second time to detect, which was really an older alert from a local test. The poller now ignores events from before the attack started.
- GitHub's OIDC token uses an immutable repo-ID subject, not `repo:owner/name`, so the role trust failed until I matched it.

## Design decisions and accepted risks

| Decision | Why |
|---|---|
| Wazuh 4.14, not 5.0 | 5.0 removes `logall_json` (raw events that chainhunt needs) and the osquery integration. |
| Only Wazuh's role can read the log bucket, and only the `cloudtrail/` and `vpc-flow-logs/` prefixes | A compromised app server can't see or tamper with what defenders see. |
| Secrets in SSM Parameter Store (SecureString), read through instance roles | No passwords in code, user data or Terraform state outputs. |
| Postgres: TLS only, one read-only user, app subnet only | Limits what a stolen DB password can do. |
| GuardDuty goes to Wazuh via EventBridge → CloudWatch Logs | S3 export needs a customer KMS key; this route costs cents. |
| NAT instance instead of a NAT gateway; one AZ | Cost. Losing the AZ is acceptable for a lab. |
| Accepted checkov findings: no detailed monitoring, ALB over HTTP, CloudTrail with SSE-S3 instead of KMS | Cost, or no domain for a certificate. The ALB only exists during web-attack sessions and only allows my IP. Each skip is commented in the Terraform. |
