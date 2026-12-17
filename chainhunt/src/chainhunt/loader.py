"""Read a run directory (data/runs/<run-id>/) into normalized events."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from chainhunt.inventory import Inventory
from chainhunt.model import Event
from chainhunt.parsers import normalize


def read_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def _find(run: Path, stem: str) -> Path | None:
    for name in (f"{stem}.jsonl.gz", f"{stem}.jsonl"):
        if (run / name).exists():
            return run / name
    return None


def load_raw(run: Path) -> list[dict[str, Any]]:
    """All events from archives, with the alert version (which has the rule) when there is one.

    Archives hold every event; alerts hold only those that matched a rule. Some
    alerts aren't in the archive export, so both are read and merged by id.
    """
    # Wazuh ids aren't unique (one id per batch of lines read), so the id plus the
    # log line identifies an event.
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for stem in ("archives", "alerts"):  # alerts second, so they replace the archive copy
        p = _find(run, stem)
        if p is None:
            continue
        for raw in read_jsonl(p):
            by_key[(str(raw.get("id", "")), raw.get("full_log", ""))] = raw
    if not by_key:
        raise FileNotFoundError(f"{run}: no archives.jsonl(.gz) or alerts.jsonl(.gz)")
    return list(by_key.values())


def learn(inv: Inventory, raws: list[dict[str, Any]]) -> None:
    """First pass: agent name<->IP, and numeric user IDs from useradd lines."""
    for raw in raws:
        agent = raw.get("agent") or {}
        inv.learn_agent(agent.get("name"), agent.get("ip"))
    for raw in raws:
        data = raw.get("data") or {}
        if (raw.get("decoder") or {}).get("name") == "useradd" and data.get("uid") and data.get("dstuser"):
            inv.learn_uid(inv.canon_host((raw.get("agent") or {}).get("name")), data["uid"], data["dstuser"])


def load_run(run: Path, inv: Inventory) -> list[Event]:
    raws = load_raw(run)
    learn(inv, raws)
    events = [e for e in (normalize(r, inv) for r in raws) if e is not None]
    events.sort(key=lambda e: (e.ts, e.event_id))
    return events


def run_hours(run: Path, events: list[Event]) -> float:
    m = run / "manifest.json"
    if m.exists():
        doc = json.loads(m.read_text())
        if doc.get("started_at") and doc.get("ended_at"):
            from chainhunt.parsers import parse_iso

            return max((parse_iso(doc["ended_at"]) - parse_iso(doc["started_at"])).total_seconds() / 3600, 1 / 60)
    if not events:
        return 0.0
    return max((events[-1].ts - events[0].ts).total_seconds() / 3600, 1 / 60)
