#!/usr/bin/env python3
"""Phase 4c: continuous detection testing.

For each technique: detonate it with Stratus Red Team (and clean up right away),
then ask the Wazuh server which expected rules fired and how long it took.
Writes results/ci/latest.md and appends results/ci/history.csv.
Exit code 1 if any expected detection is missing.

Runs in GitHub Actions (OIDC role) or locally with an SSO profile.
"""
from __future__ import annotations

import csv, datetime as dt, json, os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "ci"
TECHNIQUES = [
    # (Stratus ID, ATT&CK ID, expected Wazuh rule IDs, runbook)
    ("aws.defense-evasion.cloudtrail-stop", "T1685.002", ["100110"], "100110-aws-logging-changed.md"),
    ("aws.persistence.iam-create-admin-user", "T1136.003", ["100111", "100112"], "100111-iam-user-created.md"),
    ("aws.exfiltration.s3-backdoor-bucket-policy", "T1537", ["100113"], "100113-bucket-policy-outside-terraform.md"),
    ("aws.credential-access.ec2-get-password-data", "T1552", ["100115"], "100115-getpassworddata-burst.md"),
]
WAIT_MINUTES = int(os.environ.get("WAIT_MINUTES", "35"))


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(*cmd: str, check: bool = True) -> str:
    print("+", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        print(r.stdout[-3000:], r.stderr[-3000:], file=sys.stderr)
        raise SystemExit(f"command failed: {cmd[0]} {cmd[1] if len(cmd) > 1 else ''}")
    return r.stdout


def wazuh_instance() -> str:
    return sh("aws", "ec2", "describe-instances", "--filters", "Name=tag:Name,Values=lab-wazuh",
              "Name=instance-state-name,Values=running", "--query", "Reservations[0].Instances[0].InstanceId",
              "--output", "text").strip()


def ask_wazuh(spec: list[dict]) -> dict:
    script = (ROOT / "scripts" / "ci" / "wazuh_first_alerts.py").read_text()
    cmds = [f"export WAIT_MINUTES={WAIT_MINUTES}",
            "export WAIT_SPEC='" + json.dumps(spec) + "'",
            "cat > /tmp/wfa.py <<'PYEOF'", *script.splitlines(), "PYEOF",
            "python3 /tmp/wfa.py; rc=$?; rm -f /tmp/wfa.py; exit $rc"]
    iid = wazuh_instance()
    cid = sh("aws", "ssm", "send-command", "--instance-ids", iid, "--document-name", "AWS-RunShellScript",
             "--timeout-seconds", "120", "--comment", "lab: CI detection poll",
             "--parameters", json.dumps({"commands": cmds, "executionTimeout": [str(WAIT_MINUTES * 60 + 300)]}),
             "--query", "Command.CommandId", "--output", "text").strip()
    while True:
        time.sleep(30)
        inv = json.loads(sh("aws", "ssm", "get-command-invocation", "--command-id", cid, "--instance-id", iid, check=False) or "{}")
        if inv.get("Status") in ("Success", "Failed", "TimedOut", "Cancelled"):
            if inv["Status"] != "Success":
                raise SystemExit(f"Wazuh poll {inv['Status']}: {inv.get('StandardErrorContent', '')[-2000:]}")
            return json.loads(inv["StandardOutputContent"].strip().splitlines()[-1])["found"]


def main() -> int:
    run_started = now()
    spec = []
    for stratus_id, _, rules, _ in TECHNIQUES:
        start = now()
        # --cleanup removes the technique's resources right after detonation. The
        # evidence is already in CloudTrail; there's no reason to leave a backdoor
        # admin user or an open bucket alive while we wait for the logs.
        r = subprocess.run(["stratus", "detonate", "--cleanup", stratus_id], capture_output=True, text=True)
        print(r.stdout[-1500:], r.stderr[-1500:], flush=True)
        spec.append({"key": stratus_id, "start": start, "rules": rules, "detonated": r.returncode == 0})
    print(f"detonated {sum(s['detonated'] for s in spec)}/{len(spec)}; polling Wazuh for up to {WAIT_MINUTES} min", flush=True)
    found = ask_wazuh([{k: s[k] for k in ("key", "start", "rules")} for s in spec])

    rows = []
    for (stratus_id, mitre, rules, runbook), s in zip(TECHNIQUES, spec):
        t0 = dt.datetime.fromisoformat(s["start"].replace("Z", "+00:00"))
        for rule in rules:
            hit = found.get(f"{stratus_id}|{rule}")
            ttd = None
            if hit:
                ttd = int((dt.datetime.strptime(hit["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z") - t0).total_seconds())
            event_time = (hit or {}).get("data", {}).get("aws", {}).get("eventTime", "")
            rows.append({"run_started": run_started, "technique": stratus_id, "mitre": mitre, "rule": rule,
                         "detonated": s["detonated"], "detected": bool(hit), "event_time": event_time,
                         "time_to_detect_s": ttd,
                         "level": hit["rule"]["level"] if hit else "", "runbook": runbook})
    write_results(rows, run_started)
    missing = [r for r in rows if not r["detected"]]
    for r in rows:
        print(f'{"PASS" if r["detected"] else "FAIL"} {r["technique"]} rule {r["rule"]} ttd={r["time_to_detect_s"]}s')
    return 1 if missing else 0


def write_results(rows: list[dict], run_started: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    hist = OUT / "history.csv"
    new = not hist.exists()
    with hist.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        if new:
            w.writeheader()
        w.writerows(rows)
    passed = sum(r["detected"] for r in rows)
    md = [f"# Continuous detection test: latest run", "",
          f"**{passed} of {len(rows)} expected detections fired.** Run started {run_started} by "
          f"`{os.environ.get('GITHUB_WORKFLOW', 'local run')}`"
          + (f" ([logs]({os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}))"
             if os.environ.get("GITHUB_RUN_ID") else "") + ".", "",
          "Each technique is detonated with Stratus Red Team, cleaned up immediately, and the Wazuh indexer is polled",
          f"for the expected rule (up to {WAIT_MINUTES} minutes; CloudTrail delivery plus the 5-minute S3 pull dominate).", "",
          "| Technique | ATT&CK | Rule | Result | Time to detect | Level | Runbook |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        ttd = f'{r["time_to_detect_s"] // 60}m {r["time_to_detect_s"] % 60}s' if r["detected"] else "-"
        md.append(f'| `{r["technique"]}` | {r["mitre"]} | {r["rule"]} | {"PASS" if r["detected"] else "**FAIL**"} | {ttd} | '
                  f'{r["level"]} | [runbook](../../runbooks/{r["runbook"]}) |')
    md += ["", "History of every run: [history.csv](history.csv)."]
    (OUT / "latest.md").write_text("\n".join(md) + "\n")


if __name__ == "__main__":
    sys.exit(main())
