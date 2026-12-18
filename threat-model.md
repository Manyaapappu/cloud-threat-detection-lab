# Threat model: the lab itself

The lab is built to be attacked, but only in ways I choose. This covers what could go wrong with the lab as infrastructure: someone other than me getting in, a surprise bill, or my real data leaking.

## Assets

| Asset | Why it matters |
|---|---|
| AWS sandbox account | Anyone with admin rights here can run up the bill or attack others from my IPs |
| My SSO identity (management account) | Controls both accounts |
| Wazuh server and its logs | If the detection data can be changed, the results mean nothing |
| SSM parameters (DB and Wazuh passwords) | Keys to the data and to the dashboard |
| GitHub repo and Actions | The CI role can run Stratus attacks in the account |
| Budget ($20/month) | The lab runs on student money |

## Trust boundaries

```mermaid
flowchart LR
  ME["My laptop<br/>(SSO, 4 h sessions)"] -- "SSM / port forward only" --> AWS
  GH["GitHub Actions<br/>(OIDC, main branch only)"] -- "assume lab-github-detection-ci" --> AWS
  NET["Internet"] -- "ALB, my IP only,<br/>only during web tests" --> APP
  subgraph AWS["Sandbox account"]
    APP["lab-app (public-facing app)"] -- "5432 TLS" --> DATA["lab-data"]
    APP -- "agent" --> WZ["lab-wazuh"]
    DATA -- "agent" --> WZ
    S3[("log bucket")] -- "Wazuh role only" --> WZ
  end
```

The boundaries that matter most:
- the internet to the ALB;
- the app server to everything else;
- GitHub to AWS;
- the log bucket, which only Wazuh can read.

## Who would attack it

- **Internet scanners and bots.** They hit anything public within minutes. This is the most likely threat.
- **Someone who steals my laptop session or a GitHub token.** Less likely, but with high impact.
- **My own mistakes.** A leaked secret in a commit, an open security group, or forgetting to stop the lab. Realistically this is the biggest risk.

## STRIDE

| | Threat | Mitigation |
|---|---|---|
| **S**poofing | Stolen AWS credentials used from elsewhere | No IAM users or access keys at all; SSO with MFA; GuardDuty plus custom rule 100111 alert on any IAM user creation |
| | A fork or other branch assuming the CI role | OIDC trust pinned to this repo's immutable ID and `refs/heads/main` |
| **T**ampering | Attacker on a host edits or deletes logs | Agents ship events off the host in seconds; CloudTrail has log file validation; app and data roles can't touch the log bucket |
| | Malicious change to Terraform or workflows | Actions pinned to commit SHAs; Stratus binary checksum-verified; pre-commit runs checkov and tflint |
| **R**epudiation | Can't tell my attacks from someone else's | Every attack run writes `labels.csv` with exact times; CloudTrail records every API call |
| **I**nformation disclosure | Secrets or account details in Git | gitleaks pre-commit hook; secrets only in Parameter Store; committed log samples are sanitized |
| | Customer data leaks | The data is synthetic (9xx SSNs) |
| **D**enial of service | Bill runaway (left on, crypto-mining after a compromise) | Budget alerts at $10/$15/$18; nightly auto-stop at 11 pm PT; small instance types |
| **E**levation of privilege | App server compromise leads to the account | Instance roles are narrow: the app can read one parameter path and nothing else. The attack runs show this is the weakest link. |
| | CI role does more than run tests | Scoped to Stratus's resources, the lab's SSM commands and read-only log access; its IAM rights only cover `malicious-iam-user` and `stratus-red-team-*` roles |

## Accepted risks

| Risk | Why I accepted it | Real-world fix |
|---|---|---|
| The ALB serves HTTP, not HTTPS | No domain, so no certificate. Only my IP can reach it, and only during web tests. | ACM certificate on a real domain |
| Single AZ and a NAT instance | Saves about $30/month. Downtime doesn't matter for a lab. | Multi-AZ with NAT gateways |
| CloudTrail encrypted with SSE-S3, not KMS | A KMS key costs money and adds key policy work | Customer KMS key, so reading logs also needs `kms:Decrypt` |
| Weak `deploy` password and sudo rule during attack runs | They're the point of the exercise | Removed by `teardown-app.sh` after every run |
| No detailed CloudWatch monitoring | $2/month per server; Wazuh gives better visibility here | Turn it on in production |
| 4-hour SSO sessions | Long enough for a full attack and export session | 1 hour for admin roles |
