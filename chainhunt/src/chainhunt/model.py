"""The one schema every log source is normalized into."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True, slots=True)
class Event:
    """One normalized event.

    ``ts`` is when it happened according to the log itself (CloudTrail eventTime,
    the audit record's clock, ...). ``seen`` is when Wazuh processed it. They can
    be 15 minutes apart for cloud logs, and correlation must use ``ts``.
    """

    event_id: str
    ts: datetime
    seen: datetime
    source: str  # log source family: cloudtrail, vpcflow, guardduty, auditd, auth, zeek_conn, postgres, web, ...
    host: str  # canonical host the event happened on, or "aws" for account-level API calls
    principal: str | None  # who: "lab-app/deploy", "role:lab-server", "sso:alice", "lab-data/db:app_user"
    src_ip: str | None
    dst_ip: str | None
    action: str  # what: "ssh:failed", "aws:GetParameter", "exec:curl", "db:statement"
    obj: str  # on what: command line, URL, bucket, SQL statement, ...
    raw_source: str  # Wazuh location (and decoder) it came from
    key: str = ""  # behaviour fingerprint used for rarity against the baseline
    tags: tuple[str, ...] = ()  # e.g. "automation": started by SSM Run Command or the monitoring stack
    rule_id: str | None = None
    rule_level: int = 0
    rule_desc: str | None = None
    mitre: tuple[str, ...] = ()
    tactics: tuple[str, ...] = ()


@dataclass(slots=True)
class Signal:
    """An event worth correlating, with the reasons it was kept."""

    event: Event
    rarity: float
    reasons: list[str] = field(default_factory=list)
    mitre: tuple[str, ...] = ()
    tactics: tuple[str, ...] = ()


@dataclass(slots=True)
class Chain:
    chain_id: int
    signals: list[Signal]
    score: float = 0.0
    score_parts: dict[str, float] = field(default_factory=dict)

    @property
    def start(self) -> datetime:
        return self.signals[0].event.ts

    @property
    def end(self) -> datetime:
        return self.signals[-1].event.ts

    @property
    def hosts(self) -> list[str]:
        return sorted({s.event.host for s in self.signals})

    @property
    def principals(self) -> list[str]:
        return sorted({s.event.principal for s in self.signals if s.event.principal})

    @property
    def sources(self) -> list[str]:
        return sorted({family(s.event.source) for s in self.signals})

    @property
    def tactics(self) -> list[str]:
        from chainhunt.mitre import tactic_order

        return sorted({t for s in self.signals for t in s.tactics}, key=tactic_order)

    @property
    def techniques(self) -> list[str]:
        return sorted({t for s in self.signals for t in s.mitre})


def family(source: str) -> str:
    """zeek_conn and zeek_http are one source of evidence: Zeek."""
    return source.split("_", 1)[0] if source.startswith("zeek_") else source
