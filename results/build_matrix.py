#!/usr/bin/env python3
"""Build the detection matrix from an attack run and the baseline runs.

For each labelled attack step, look for evidence in Wazuh's output:
  * "detected" = an ALERT (a rule fired) that matches the step's evidence
  * "seen"     = the raw event is in the archive, but no rule fired
  * "missed"   = no evidence at all
Then count how often the same rules fire in baseline runs (false positives).

Usage: build_matrix.py data/runs/attack-001 data/runs/baseline-001 data/runs/baseline-002
"""
from __future__ import annotations

import csv
import re
import datetime as dt
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

WINDOW_AFTER = dt.timedelta(minutes=30)  # CloudTrail/GuardDuty can lag 5-20 min
OUT_DIR = "."
MIN_LEVEL = 7  # below this, nobody triages it: counted as "Low only", not detected


def load(path: Path) -> list[dict]:
    with gzip.open(path, "rt") as f:
        return [json.loads(line) for line in f if line.strip()]


def ts(e: dict) -> dt.datetime:
    return dt.datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")


def aws(e: dict) -> dict:
    return e.get("data", {}).get("aws", {})


def text(e: dict) -> str:
    return e.get("full_log", "") or json.dumps(e.get("data", {}))


def on(e: dict, agent: str) -> bool:
    return e.get("agent", {}).get("name") == agent


def ct(*names: str):
    return lambda e: aws(e).get("eventName") in names


# How to recognise each step's evidence. Each returns (predicate, source name).
MATCHERS = {
    "aws.defense-evasion.cloudtrail-stop": (ct("StopLogging"), "CloudTrail"),
    "aws.persistence.iam-create-admin-user": (ct("CreateUser", "AttachUserPolicy"), "CloudTrail"),
    "aws.exfiltration.s3-backdoor-bucket-policy": (ct("PutBucketPolicy"), "CloudTrail"),
    "aws.credential-access.ec2-get-password-data": (ct("GetPasswordData"), "CloudTrail"),
    "ec2-enumerate-from-instance": (
        lambda e: "lab-server" in json.dumps(aws(e).get("userIdentity", {}))
        and aws(e).get("eventName") in {"ListRoles", "ListUsers", "GetAccountSummary", "GetAccountAuthorizationDetails",
                                        "DescribeSnapshots", "DescribeTrails", "ListDetectors", "ListBuckets"},
        "CloudTrail"),
    "ec2-steal-instance-credentials": (
        lambda e: ("lab-server" in json.dumps(aws(e).get("userIdentity", {}))
                   and aws(e).get("eventName") in {"GetCallerIdentity", "DescribeInstances"}
                   and not str(aws(e).get("sourceIPAddress", "")).startswith("10."))
        or "InstanceCredentialExfiltration" in text(e),
        "CloudTrail/GuardDuty"),
    "sqli_probe": (lambda e: on(e, "lab-app") and "juice-shop" in e.get("location", "")
                   and "/rest/products/search?q=" in text(e) and ("%27" in text(e) or "'" in text(e)), "Juice Shop log"),
    "sqli_login_bypass": (lambda e: on(e, "lab-app") and "juice-shop" in e.get("location", "")
                          and "POST /rest/user/login" in text(e) and "172.17" not in text(e)[:20], "Juice Shop log"),
    "sqli_union_dump": (lambda e: on(e, "lab-app") and "UNION" in text(e).upper(), "Juice Shop log"),
    "ssh_bruteforce": (lambda e: on(e, "lab-app") and "deploy" in text(e)
                       and ("Failed password" in text(e) or "authentication failure" in text(e)), "auth log (journald)"),
    "ssh_login_recon": (lambda e: on(e, "lab-app") and "Accepted password for deploy" in text(e), "auth log (journald)"),
    "sudo_privesc": (lambda e: on(e, "lab-app") and (("/usr/bin/find" in text(e) and "sudo" in text(e).lower())
                     or ('a0="find"' in text(e) and '"-exec"' in text(e) and "/bin/bash" in text(e))), "auth log/auditd"),
    "persistence": (lambda e: on(e, "lab-app") and ("sysupdate" in text(e)), "auditd/auth log"),
    "steal_db_secret": (lambda e: (aws(e).get("eventName") == "GetParameter"
                         and "postgres" in json.dumps(aws(e).get("requestParameters", {})))
                        or (on(e, "lab-app") and "get-parameter" in text(e) and "auid=4294967295" not in text(e)),
                        "CloudTrail/auditd"),
    "bulk_read_customers": (lambda e: on(e, "lab-data") and "postgresql" in e.get("location", "")
                            and "customers" in text(e) and ("COPY" in text(e) or "SELECT *" in text(e)), "Postgres log"),
    "exfil_http": (lambda e: on(e, "lab-app") and (":8080" in text(e)
                   or ("zeek" in e.get("location", "") and str(e.get("data", {}).get("id", {}).get("resp_p")) == "8080")),
                   "Zeek/auditd"),
}


# Alerts that match a step's evidence only by coincidence. Example: the sudo alert's
# log line contains the exfiltration command, but that alert is about sudo, not exfil.
NOT_EVIDENCE = {"exfil_http": {"5402", "5403"}, "bulk_read_customers": {"5402", "5403"},
                "steal_db_secret": {"5402", "5403"}}


NOTES = """
## What this shows (read before Phase 4)

- **Host attacks are caught well; the data theft is not.** Brute force, the login after it, sudo and the new
  sudo user all raised alerts within 10 seconds. The three steps that actually hurt (stealing the DB password,
  copying the customer table, sending it out) raised **no alert**, though every one is in the logs.
- **Cloud alerts are "detected" but nearly invisible.** StopLogging, CreateUser and PutBucketPolicy only hit
  Wazuh's generic level-3 CloudTrail rule (80202). Nobody triages level 3, so in practice these are misses.
- **GuardDuty saw the stolen credentials** (`InstanceCredentialExfiltration.OutsideAWS`, severity 8) and the
  finding reached Wazuh's archive, but no Wazuh rule decodes GuardDuty findings that arrive via CloudWatch Logs.
- **The secret theft looks like normal traffic in CloudTrail.** The app reads the same Parameter Store value
  during baselines. Only the host context (a root shell spawned by `sudo find` just before) makes it suspicious.
  That's the case for chainhunt: no single source shows the attack, the sequence does.
- Time to detect for cloud steps is mostly CloudTrail delivery delay (about 1-5 minutes), not Wazuh.
"""


def scrub(text: str) -> str:
    """Keep the account ID and SSO user name out of files that get committed."""
    text = re.sub(r"(arn:aws:[a-z]+::)\d{12}:", r"\g<1>123456789012:", text)
    return re.sub(r"(AWSReservedSSO_[A-Za-z]+_)[0-9a-f]{16}/[\w.@+=-]+", r"\g<1>0123456789abcdef/alice", text)


def main() -> None:
    attack = Path(sys.argv[1])
    baselines = [Path(p) for p in sys.argv[2:]]
    labels = list(csv.DictReader(open(attack / "labels.csv")))
    alerts = load(attack / "alerts.jsonl.gz")
    archives = load(attack / "archives.jsonl.gz")
    base_rules = Counter()
    base_hours = 0.0
    for b in baselines:
        m = json.load(open(b / "manifest.json"))
        base_hours += (dt.datetime.fromisoformat(m["ended_at"].replace("Z", "+00:00"))
                       - dt.datetime.fromisoformat(m["started_at"].replace("Z", "+00:00"))).total_seconds() / 3600
        base_rules.update(a["rule"]["id"] for a in load(b / "alerts.jsonl.gz"))

    rows = []
    for lab in labels:
        pred, source = MATCHERS.get(lab["step"], (lambda e: False, "?"))
        start = dt.datetime.fromisoformat(lab["start_utc"].replace("Z", "+00:00")) - dt.timedelta(seconds=5)
        end = dt.datetime.fromisoformat(lab["end_utc"].replace("Z", "+00:00")) + WINDOW_AFTER
        hits = sorted((a for a in alerts if start <= ts(a) <= end and pred(a)
                       and a["rule"]["id"] not in NOT_EVIDENCE.get(lab["step"], set())), key=ts)
        seen = [e for e in archives if start <= ts(e) <= end and pred(e)]
        if hits and max(int(a["rule"]["level"]) for a in hits) >= MIN_LEVEL:
            hits = [a for a in hits if int(a["rule"]["level"]) >= MIN_LEVEL]
            status = "Yes"
            first = hits[0]
            ttd = int((ts(first) - start).total_seconds())
            rules = Counter(f'{a["rule"]["id"]}: {a["rule"]["description"]}' for a in hits)
            rule_txt = "; ".join(r for r, _ in rules.most_common(2))
            sev = max(int(a["rule"]["level"]) for a in hits)
            fp = sum(base_rules[a["rule"]["id"]] for a in {a["rule"]["id"]: a for a in hits}.values())
        elif hits:
            status = "Low only"
            ttd = int((ts(hits[0]) - start).total_seconds())
            rule_txt = "; ".join(r for r, _ in Counter(f'{a["rule"]["id"]}: {a["rule"]["description"]}' for a in hits).most_common(1))
            sev = max(int(a["rule"]["level"]) for a in hits)
            fp = sum(base_rules[a["rule"]["id"]] for a in {a["rule"]["id"]: a for a in hits}.values())
        else:
            status = "Seen, no alert" if seen else "No"
            ttd, rule_txt, sev, fp = None, "-", "-", "-"
        rows.append({
            "Technique": lab["technique"], "MITRE ATT&CK ID": lab["mitre_id"].replace(";", ", "),
            "Detected?": status, "Source(s) that saw it": source if (hits or seen) else "-",
            "Rule fired": scrub(rule_txt), "Time to detect": f"{ttd}s" if ttd is not None else "-",
            "Severity": f"level {sev}" if sev != "-" else "-",
            "False positives in baseline": f"{fp} in {base_hours:.0f}h" if fp != "-" else "-",
            "Raw events": len(seen),
        })

    out = Path(sys.argv[0]).resolve().parent / OUT_DIR
    with open(out / "detection-matrix.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    cols = [c for c in rows[0] if c != "Raw events"]
    md = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    md += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    detected = sum(r["Detected?"] == "Yes" for r in rows)
    seen = sum(r["Detected?"] == "Seen, no alert" for r in rows)
    low = sum(r["Detected?"] == "Low only" for r in rows)
    summary = (f"**{detected} of {len(rows)} steps raised an alert of level {MIN_LEVEL}+, {low} only a low-level alert, "
               f"{seen} were in the logs with no alert, {len(rows) - detected - seen - low} not seen.** "
               f"Run `{attack.name}`; baseline: {base_hours:.0f} hours.")
    (out / "detection-matrix.md").write_text(
        "# Detection matrix (Phase 3, before tuning)\n\n" + summary + "\n\n" + "\n".join(md) + "\n\n"
        "Generated by `results/build_matrix.py` from `data/runs/`. *Seen, no alert* rows are Phase 4's job: write a rule.\n"
        + NOTES)
    print(summary)


if __name__ == "__main__":
    main()
