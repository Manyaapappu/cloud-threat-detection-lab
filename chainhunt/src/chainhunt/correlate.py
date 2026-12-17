"""Pick the events worth a look (signals), link them into chains, score the chains."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from chainhunt.baseline import Baseline
from chainhunt.inventory import Inventory
from chainhunt.mitre import map_event
from chainhunt.model import Chain, Event, Signal, family


@dataclass(frozen=True)
class Settings:
    window: timedelta = timedelta(minutes=10)  # max gap between two linked events
    min_rarity: float = 3.0  # keep behaviours seen less than ~1 in 1,000 baseline events of that source
    alert_level: int = 7  # Wazuh alerts at or above this are always signals
    low_alert_max_rate: float = 2.0  # level 3-6 alerts count only if they fire < 2x/hour normally
    low_alert_min_rarity: float = 2.0  # ...and the behaviour itself isn't routine (a new rule on old noise)
    threshold: float = 25.0  # chains scoring below this aren't reported (see README: calibration)
    # Sources whose rarity is meaningful. osquery/systemd keys churn (PIDs, kworker names),
    # so those only count through Wazuh alerts.
    rarity_sources: frozenset[str] = frozenset(
        {"cloudtrail", "vpcflow", "auditd", "auth", "zeek_conn", "zeek_http", "zeek_dns", "postgres", "web", "app_log"}
    )


def select_signals(events: list[Event], base: Baseline, s: Settings) -> list[Signal]:
    out: list[Signal] = []
    for e in events:
        reasons: list[str] = []
        rarity = base.rarity(e)
        if e.source == "guardduty":
            reasons.append("GuardDuty finding")
        if e.rule_level >= s.alert_level:
            reasons.append(f"alert {e.rule_id} level {e.rule_level}")
        elif e.rule_level >= 3 and base.rule_rate(e.rule_id) < s.low_alert_max_rate and rarity >= s.low_alert_min_rarity:
            reasons.append(f"rare alert {e.rule_id} level {e.rule_level}")
        if e.source in s.rarity_sources and rarity >= s.min_rarity and "automation" not in e.tags:
            seen = base.keys.get(e.key, 0)
            reasons.append("never seen in baseline" if seen == 0 else f"seen {seen}x in {base.hours:.0f}h of baseline")
        if reasons:
            techs, tacs = map_event(e)
            out.append(Signal(e, rarity, reasons, techs, tacs))
    return out


def entities(e: Event, inv: Inventory) -> set[str]:
    """What an event is about. Two signals close in time that share one are linked.

    Internal IPs become host names, so "10.20.20.138 brute-forced lab-app" links to
    everything that later happens on or from lab-data.
    """
    ents: set[str] = set()
    if e.host not in ("aws", "unknown"):
        ents.add(f"host:{e.host}")
    if e.principal:
        ents.add(f"who:{e.principal}")
    for ip in (e.src_ip, e.dst_ip):
        if not ip:
            continue
        h = inv.host_of_ip(ip)
        ents.add(f"host:{h}" if h else f"ip:{ip}")
    return ents


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.p = list(range(n))

    def find(self, i: int) -> int:
        while self.p[i] != i:
            self.p[i] = self.p[self.p[i]]
            i = self.p[i]
        return i

    def union(self, a: int, b: int) -> None:
        self.p[self.find(a)] = self.find(b)


def link(signals: list[Signal], inv: Inventory, s: Settings) -> list[list[Signal]]:
    """Single-linkage in time: a signal joins the group of the last signal that shared an
    entity with it, if that was at most ``window`` earlier."""
    signals = sorted(signals, key=lambda x: x.event.ts)
    uf = _UnionFind(len(signals))
    last: dict[str, int] = {}
    for i, sig in enumerate(signals):
        for ent in entities(sig.event, inv):
            j = last.get(ent)
            if j is not None and sig.event.ts - signals[j].event.ts <= s.window:
                uf.union(i, j)
            last[ent] = i
    groups: dict[int, list[Signal]] = {}
    for i, sig in enumerate(signals):
        groups.setdefault(uf.find(i), []).append(sig)
    return list(groups.values())


def score(chain: Chain) -> None:
    """More attack stages, more independent sources agreeing, rarer behaviour, higher alerts.

    Each normal-traffic run was scored against a model of the other two (leave-one-out):
    the highest normal chain scored 16.6, both attack runs about 52, so 25 sits between.
    """
    stages = len(chain.tactics)
    sources = len({family(x.event.source) for x in chain.signals})
    top_rarity = sum(sorted((x.rarity for x in chain.signals), reverse=True)[:5])
    max_level = max((x.event.rule_level for x in chain.signals), default=0)
    parts = {
        "stages": 2.0 * stages,
        "sources": 1.5 * sources,
        "rarity": 0.5 * top_rarity,
        "alert": 0.3 * max_level,
    }
    chain.score_parts = {k: round(v, 1) for k, v in parts.items()}
    chain.score = round(sum(parts.values()), 1)


def hunt(events: list[Event], base: Baseline, inv: Inventory, s: Settings) -> tuple[list[Signal], list[Chain]]:
    signals = select_signals(events, base, s)
    chains = [Chain(0, sorted(g, key=lambda x: x.event.ts)) for g in link(signals, inv, s)]
    for c in chains:
        score(c)
    chains.sort(key=lambda c: -c.score)
    for i, c in enumerate(chains, 1):
        c.chain_id = i
    return signals, chains
