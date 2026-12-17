"""What normal looks like: how often each behaviour key and each rule occurred
in baseline runs (normal traffic, no attacks)."""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from chainhunt.model import Event


@dataclass
class Baseline:
    hours: float = 0.0
    keys: Counter[str] = field(default_factory=Counter)
    per_source: Counter[str] = field(default_factory=Counter)
    rules: Counter[str] = field(default_factory=Counter)
    runs: list[str] = field(default_factory=list)

    def add(self, run_name: str, events: list[Event], hours: float) -> None:
        self.runs.append(run_name)
        self.hours += hours
        for e in events:
            self.keys[e.key] += 1
            self.per_source[e.source] += 1
            if e.rule_id and e.rule_level > 0:
                self.rules[e.rule_id] += 1

    def rarity(self, e: Event) -> float:
        """-log10 of how often this behaviour happens. 0 = every event; ~4 = never in 10,000.

        Add-one smoothing keeps unseen behaviours finite and ranks them by how much
        baseline data we had for that source.
        """
        n = self.per_source.get(e.source, 0)
        return -math.log10((self.keys.get(e.key, 0) + 1) / (n + 2))

    def rule_rate(self, rule_id: str | None) -> float:
        """Times per hour this rule fired in the baseline."""
        if not rule_id or self.hours <= 0:
            return 0.0
        return self.rules.get(rule_id, 0) / self.hours

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({"runs": self.runs, "hours": self.hours, "keys": self.keys,
                                    "per_source": self.per_source, "rules": self.rules}, indent=0, sort_keys=True))

    @classmethod
    def load(cls, path: Path) -> Baseline:
        d = json.loads(path.read_text())
        return cls(hours=d["hours"], keys=Counter(d["keys"]), per_source=Counter(d["per_source"]),
                   rules=Counter(d["rules"]), runs=d["runs"])
