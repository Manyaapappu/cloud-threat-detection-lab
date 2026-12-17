#!/usr/bin/env python3
"""Add Phase 3 (before) vs Phase 4 (after) columns and the tuning numbers to the matrix.

Usage: add_before_after.py results/detection-matrix-before.csv data/runs/baseline-001 data/runs/baseline-002 -- data/runs/baseline-003
Reads results/detection-matrix.csv (after) and rewrites results/detection-matrix.md.
"""
import csv, datetime as dt, gzip, json, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
args = sys.argv[1:]
before_csv = args[0]
split = args.index("--")
before_runs, after_runs = [Path(p) for p in args[1:split]], [Path(p) for p in args[split + 1:]]


def stats(runs):
    hours, counts, high = 0.0, Counter(), 0
    for r in runs:
        m = json.load(open(r / "manifest.json"))
        h = (dt.datetime.fromisoformat(m["ended_at"].replace("Z", "+00:00"))
             - dt.datetime.fromisoformat(m["started_at"].replace("Z", "+00:00"))).total_seconds() / 3600
        hours += h
        for line in gzip.open(r / "alerts.jsonl.gz", "rt"):
            a = json.loads(line)
            # Re-score the first version of 100152 as the narrowed rule would: internal destinations only.
            if a["rule"]["id"] == "100152" and not a.get("data", {}).get("aws", {}).get("dstaddr", "").startswith("10.20."):
                a["rule"]["id"], a["rule"]["level"] = "100153", 3
            counts[a["rule"]["id"]] += 1
            high += int(a["rule"]["level"]) >= 7
    return hours, counts, high


before = {r["Technique"]: r for r in csv.DictReader(open(before_csv))}
after = list(csv.DictReader(open(HERE / "detection-matrix.csv")))
cols = ["Technique", "MITRE ATT&CK ID", "Before (Phase 3)", "Detected?", "Source(s) that saw it", "Rule fired",
        "Time to detect", "Severity", "False positives in baseline"]
md = ["| " + " | ".join(c if c != "Detected?" else "After (Phase 4)" for c in cols) + " |", "|" + "---|" * len(cols)]
for r in after:
    r["Before (Phase 3)"] = before.get(r["Technique"], {}).get("Detected?", "-")
    md.append("| " + " | ".join(r[c] for c in cols) + " |")

bh, bc, bhigh = stats(before_runs)
ah, ac, ahigh = stats(after_runs)
tune = [
    "| Measure (per hour of normal traffic) | Before tuning | After tuning |", "|---|---|---|",
    f"| All alerts | {sum(bc.values()) / bh:,.0f} | {sum(ac.values()) / ah:,.0f} |",
    f"| VPC Flow ACCEPT alerts (rule 80401) | {bc['80401'] / bh:,.0f} | {ac['80401'] / ah:,.0f} |",
    f"| VPC Flow REJECT alerts (rule 80402) | {bc['80402'] / bh:,.0f} | {ac['80402'] / ah:,.0f} |",
    f"| Alerts of level 7+ (what an analyst triages) | {bhigh / bh:,.1f} | {ahigh / ah:,.1f} |",
]
det_b = sum(1 for r in before.values() if r["Detected?"] == "Yes")
det_a = sum(1 for r in after if r["Detected?"] == "Yes")
text = f"""# Detection matrix

**Phase 4 result: {det_a} of {len(after)} attack steps now raise an alert of level 7+ (was {det_b} of {len(before)} in Phase 3).**
Attack runs: `attack-001` (before, stock Wazuh rules) and `attack-002` (after, `detections/wazuh/lab_rules.xml`).
Cloud detections are re-tested weekly by GitHub Actions: see [ci/latest.md](ci/latest.md).
"Detected" means a rule of level 7 or higher fired; level 3-6 alerts are counted as *Low only*, because nobody triages them.

{chr(10).join(md)}

## Tuning: VPC Flow Logs (rules 80401/80402)

In the Phase 2 baselines, VPC Flow rules were about 65% of all alerts, mostly normal traffic and internet scanners
hitting the NAT's public IP. Rules 100150/100151 drop those to level 0 (still in the archive for hunting), and
100152 raises internal-to-internal rejects, which are rare and suggest lateral movement.

{chr(10).join(tune)}

Baselines: before = {", ".join(p.name for p in before_runs)} ({bh:.1f} h), after = {", ".join(p.name for p in after_runs)} ({ah:.1f} h).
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
"""
(HERE / "detection-matrix.md").write_text(text)
print(f"before {det_b}/{len(before)}  after {det_a}/{len(after)}")
print("\n".join(tune))
