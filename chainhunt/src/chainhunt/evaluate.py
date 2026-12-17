"""Measure chains against labels.csv (what the attack scripts actually did, and when)."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from chainhunt.model import Chain, Event, family
from chainhunt.parsers import parse_iso

# labels.csv expected_sources -> our source families
SOURCE_MAP = {
    "cloudtrail": {"cloudtrail"}, "guardduty": {"guardduty"}, "juiceshop": {"web", "app_log"},
    "zeek": {"zeek"}, "auth": {"auth"}, "flow": {"vpcflow"}, "auditd": {"auditd"},
    "osquery": {"osquery"}, "postgres": {"postgres"},
}
# Steps are 20-30 s apart, so a step only matches events within seconds of it.
# Events are placed by their own timestamps, so log delivery delay doesn't matter,
# except for sources that summarize: VPC Flow (1-minute windows) and GuardDuty
# (a finding is published minutes after the activity).
BEFORE = timedelta(seconds=5)
AFTER = {"vpcflow": timedelta(seconds=90), "guardduty": timedelta(minutes=30)}
AFTER_DEFAULT = timedelta(seconds=10)
CHAIN_SLACK = timedelta(minutes=2)  # for "is this event part of the attack at all"


@dataclass
class Label:
    chain_id: str
    step: str
    tactic: str
    hosts: set[str]
    start: datetime
    end: datetime
    sources: set[str]

    def matches(self, e: Event) -> bool:
        if not (self.start - BEFORE <= e.ts <= self.end + AFTER.get(family(e.source), AFTER_DEFAULT)):
            return False
        if family(e.source) not in self.sources:
            return False
        return e.host in self.hosts or e.host == "aws" or not self.hosts


def read_labels(run: Path) -> list[Label]:
    p = run / "labels.csv"
    if not p.exists():
        return []
    out = []
    for r in csv.DictReader(p.open()):
        hosts = {x.split(":")[0] for x in (r["actor_host"], r["target"]) if x.split(":")[0].startswith("lab-")}
        out.append(Label(r["chain_id"], r["step"], r["tactic"], hosts, parse_iso(r["start_utc"]), parse_iso(r["end_utc"]),
                         set().union(*(SOURCE_MAP.get(s, {s}) for s in r["expected_sources"].split("|")))))
    return out


@dataclass
class Result:
    run: str
    events: int
    alerts: int  # Wazuh alerts level >= 3
    signals: int
    chains_reported: int
    steps: int = 0
    steps_found: list[str] = field(default_factory=list)
    steps_visible: list[str] = field(default_factory=list)  # in the logs at all
    chain_events: int = 0
    chain_events_attack: int = 0
    labelled_chains: dict[str, list[int]] = field(default_factory=dict)  # label chain -> reported chain ids

    @property
    def recall(self) -> float:
        return len(self.steps_found) / self.steps if self.steps else 0.0

    @property
    def precision(self) -> float:
        return self.chain_events_attack / self.chain_events if self.chain_events else 0.0

    @property
    def reduction(self) -> float:
        return self.alerts / self.chains_reported if self.chains_reported else float(self.alerts)


def attack_related(e: Event, labels: list[Label]) -> bool:
    """Inside a labelled chain's time span, on a host (or account) that chain involved."""
    by_chain: dict[str, list[Label]] = {}
    for lb in labels:
        by_chain.setdefault(lb.chain_id, []).append(lb)
    for steps in by_chain.values():
        start = min(s.start for s in steps) - CHAIN_SLACK
        end = max(s.end for s in steps) + CHAIN_SLACK
        hosts = set().union(*(s.hosts for s in steps))
        cloud = any(s.sources & {"cloudtrail", "guardduty"} for s in steps)
        if start <= e.ts <= end and (e.host in hosts or (cloud and e.host == "aws")):
            return True
    return False


def evaluate(run: Path, events: list[Event], signals: int, reported: list[Chain]) -> Result:
    labels = read_labels(run)
    res = Result(run.name, len(events), sum(e.rule_level >= 3 for e in events), signals, len(reported), steps=len(labels))
    chain_events = [(c.chain_id, s.event) for c in reported for s in c.signals]
    res.chain_events = len(chain_events)
    res.chain_events_attack = sum(attack_related(e, labels) for _, e in chain_events) if labels else 0
    for lb in labels:
        if any(lb.matches(e) for e in events):
            res.steps_visible.append(lb.step)
        hit = sorted({cid for cid, e in chain_events if lb.matches(e)})
        if hit:
            res.steps_found.append(lb.step)
            res.labelled_chains.setdefault(lb.chain_id, [])
            res.labelled_chains[lb.chain_id] = sorted(set(res.labelled_chains[lb.chain_id]) | set(hit))
        else:
            res.labelled_chains.setdefault(lb.chain_id, res.labelled_chains.get(lb.chain_id, []))
    return res
