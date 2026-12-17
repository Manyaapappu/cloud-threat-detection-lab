from __future__ import annotations

import json
from pathlib import Path

import pytest

from chainhunt.inventory import Inventory

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture()
def inv() -> Inventory:
    return Inventory.load(FIX / "inventory.json")


@pytest.fixture()
def raws() -> list[dict]:
    """Real Wazuh events from the attack-002 run, one per log source, sanitized
    (documentation IPs, example account and key IDs, fake instance IDs)."""
    return [json.loads(line) for line in (FIX / "events.jsonl").read_text().splitlines()]
