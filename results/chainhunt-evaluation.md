# chainhunt evaluation

Threshold: chains scoring **25.0** or more are reported.

## Attack runs (model: all 3 baselines)

| Run | Events | Wazuh alerts (L3+) | Signals | Chains reported | Alert reduction | Steps found (recall) | Steps in logs at all | Event precision |
|---|---|---|---|---|---|---|---|---|
| attack-001 | 17,603 | 7,083 | 2,149 | 1 | 7,083× | 15/16 (94%) | 16/16 | 76% |
| attack-002 | 7,529 | 399 | 1,495 | 1 | 399× | 15/16 (94%) | 16/16 | 99% |

**attack-001:** labelled chains → reported chains: cloud-1 → [1], chain-1 → [1]. Missed but in the logs: sqli_login_bypass. Not in any log: 0.

**attack-002:** labelled chains → reported chains: cloud-1 → [1], chain-1 → [1]. Missed but in the logs: sqli_login_bypass. Not in any log: 0.

## Normal traffic (leave-one-out: each baseline against a model of the other two)

| Baseline run | Hours | Chains reported (false positives) | Highest chain score |
|---|---|---|---|
| baseline-001 | 1.5 | 0 | 14.8 |
| baseline-002 | 1.5 | 0 | 16.6 |
| baseline-003 | 1.0 | 0 | 16.5 |
