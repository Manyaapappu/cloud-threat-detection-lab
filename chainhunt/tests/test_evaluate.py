from __future__ import annotations

import csv
from datetime import datetime, timezone

from chainhunt.evaluate import evaluate, read_labels
from chainhunt.model import Chain, Event, Signal

UTC = timezone.utc


def write_labels(tmp_path):
    with (tmp_path / "labels.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run_id", "chain_id", "step", "technique", "mitre_id", "tactic", "actor_host", "target",
                    "start_utc", "end_utc", "expected_sources"])
        w.writerow(["t", "c1", "brute", "SSH brute force", "T1110.001", "credential-access", "lab-data", "lab-app:sshd",
                    "2026-12-17T05:24:30Z", "2026-12-17T05:25:30Z", "auth|flow"])
        w.writerow(["t", "c1", "exfil", "Exfil", "T1041", "exfiltration", "lab-app:root", "lab-data:8080",
                    "2026-12-17T05:28:23Z", "2026-12-17T05:28:23Z", "zeek|auditd"])


def e(h, m, s, source, host="lab-app") -> Event:
    t = datetime(2026, 12, 17, h, m, s, tzinfo=UTC)
    return Event(f"{m}{s}{source}", t, t, source, host, None, None, None, "a", "", "t", "k", (), None, 3)


def test_labels_parse(tmp_path):
    write_labels(tmp_path)
    labels = read_labels(tmp_path)
    assert [lb.step for lb in labels] == ["brute", "exfil"]
    assert labels[0].sources == {"auth", "vpcflow"}
    assert labels[1].hosts == {"lab-app", "lab-data"}


def test_recall_precision_reduction(tmp_path):
    write_labels(tmp_path)
    in_brute = e(5, 25, 0, "auth")
    exfil_wrong_source = e(5, 28, 25, "postgres", host="lab-data")  # right time, wrong kind of evidence
    noise = e(6, 0, 0, "auth")  # long after the attack
    chain = Chain(1, [Signal(x, 4.0) for x in (in_brute, exfil_wrong_source, noise)])
    res = evaluate(tmp_path, [in_brute, exfil_wrong_source, noise], signals=3, reported=[chain])
    assert res.steps_found == ["brute"]
    assert res.recall == 0.5
    assert res.precision == 2 / 3  # the 06:00 event is outside the attack's time span
    assert res.reduction == 3.0  # 3 alerts -> 1 chain
    assert res.labelled_chains == {"c1": [1]}
