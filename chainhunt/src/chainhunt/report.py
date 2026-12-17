"""Terminal timeline and Markdown/HTML report per chain."""

from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from chainhunt.evaluate import Result
from chainhunt.mitre import tactic_order
from chainhunt.model import Chain, Signal

RUNBOOKS = Path(__file__).resolve().parents[3] / "runbooks"


@dataclass
class Row:
    first: datetime
    last: datetime
    count: int
    sig: Signal  # the strongest signal in the group

    @property
    def important(self) -> bool:
        return bool(self.sig.tactics) or self.sig.event.rule_level >= 7 or self.sig.event.source == "guardduty"


def grouped(chain: Chain) -> list[Row]:
    """Collapse runs of the same behaviour (67 failed SSH logins = one row)."""
    rows: list[Row] = []
    for s in chain.signals:
        e = s.event
        prev = rows[-1].sig.event if rows else None
        if prev and prev.host == e.host and prev.action == e.action and prev.source == e.source:
            r = rows[-1]
            r.last, r.count = e.ts, r.count + 1
            if e.rule_level > r.sig.event.rule_level:
                r.sig = s
        else:
            rows.append(Row(e.ts, e.ts, 1, s))
    return rows


def _why(s: Signal) -> str:
    return "; ".join(s.reasons)


def _rule(s: Signal) -> str:
    e = s.event
    return f"{e.rule_id} (L{e.rule_level})" if e.rule_id and e.rule_level else ""


def runbook_for(rule_id: str | None) -> str | None:
    if not rule_id or not RUNBOOKS.exists():
        return None
    hits = sorted(RUNBOOKS.glob(f"{rule_id}-*.md"))
    return hits[0].name if hits else None


# ---------------------------------------------------------------- terminal

C = {"b": "\033[1m", "dim": "\033[2m", "red": "\033[31m", "yel": "\033[33m", "cyan": "\033[36m", "0": "\033[0m"}


def terminal(chain: Chain, max_rows: int = 40, color: bool = True, only_important: bool = False) -> str:
    c = C if color else {k: "" for k in C}
    out = [
        f"{c['b']}Chain {chain.chain_id}  score {chain.score}{c['0']}  {chain.start:%Y-%m-%d %H:%M:%S} -> {chain.end:%H:%M:%S} UTC  "
        f"({len(chain.signals)} signals)",
        f"  hosts: {', '.join(chain.hosts)}   who: {', '.join(chain.principals[:6])}{' ...' if len(chain.principals) > 6 else ''}",
        f"  stages: {' > '.join(chain.tactics) or '-'}",
        f"  sources: {', '.join(chain.sources)}   techniques: {', '.join(chain.techniques) or '-'}",
        f"  score parts: {chain.score_parts}",
        "",
    ]
    rows = [r for r in grouped(chain) if r.important] if only_important else grouped(chain)
    for r in rows[:max_rows]:
        e = r.sig.event
        tag = c["red"] if e.rule_level >= 10 else (c["yel"] if r.important else c["dim"])
        cnt = f" x{r.count}" if r.count > 1 else ""
        tac = f" [{', '.join(r.sig.tactics)}]" if r.sig.tactics else ""
        out.append(f"  {tag}{r.first:%H:%M:%S}{c['0']} {e.host:<10} {e.source:<10} {e.action[:28]:<28}{cnt:<6} "
                   f"{e.obj[:60]}{c['cyan']}{tac}{c['0']} {c['dim']}{_rule(r.sig)}{c['0']}")
    if len(rows) > max_rows:
        out.append(f"  {c['dim']}... {len(rows) - max_rows} more rows in the report{c['0']}")
    return "\n".join(out)


# ---------------------------------------------------------------- markdown

def _md_cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def markdown(chain: Chain, run_name: str) -> str:
    rows = grouped(chain)
    key = [r for r in rows if r.important]
    rules = sorted({s.event.rule_id for s in chain.signals if s.event.rule_id and runbook_for(s.event.rule_id)})
    lines = [
        f"# Chain {chain.chain_id} ({run_name}): score {chain.score}",
        "",
        f"- **When:** {chain.start:%Y-%m-%d %H:%M:%S} to {chain.end:%H:%M:%S} UTC",
        f"- **Hosts:** {', '.join(chain.hosts)}",
        f"- **Who:** {', '.join(chain.principals) or '-'}",
        f"- **Attack stages:** {' → '.join(chain.tactics) or '-'}",
        f"- **ATT&CK techniques:** {', '.join(chain.techniques) or '-'}",
        f"- **Sources that agree:** {', '.join(chain.sources)}",
        f"- **Score:** {chain.score} = " + " + ".join(f"{k} {v}" for k, v in chain.score_parts.items()),
        f"- **Signals:** {len(chain.signals)} events in {len(rows)} groups",
        "",
        "## Key events",
        "",
        "| Time (UTC) | Host | Source | What | Detail | Stage | Rule | Why flagged |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in key:
        e = r.sig.event
        lines.append(f"| {r.first:%H:%M:%S} | {e.host} | {e.source} | {_md_cell(e.action)}{f' ×{r.count}' if r.count > 1 else ''} | "
                     f"{_md_cell(e.obj[:120])} | {', '.join(r.sig.tactics)} | {_rule(r.sig)} | {_md_cell(_why(r.sig))} |")
    if rules:
        lines += ["", "## Runbooks", ""] + [f"- [{rid}](../../../runbooks/{runbook_for(rid)})" for rid in rules]
    lines += ["", "## Full timeline", "", "| Time (UTC) | Host | Source | Who | What | Detail | Why flagged |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        e = r.sig.event
        lines.append(f"| {r.first:%H:%M:%S} | {e.host} | {e.source} | {_md_cell(e.principal or '')} | {_md_cell(e.action)}"
                     f"{f' ×{r.count}' if r.count > 1 else ''} | {_md_cell(e.obj[:120])} | {_md_cell(_why(r.sig))} |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- html

CSS = """body{font:14px system-ui,sans-serif;margin:2rem;color:#1d2433}table{border-collapse:collapse;width:100%;margin:1rem 0}
td,th{border:1px solid #d5dae3;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f0f3f8}
tr.hi td{background:#fff6e0}tr.crit td{background:#fde8e8}code{font-size:12px}.stage{display:inline-block;padding:2px 8px;
margin:2px;border-radius:10px;background:#e4ecfb}h1{font-size:20px}"""


def to_html(chain: Chain, run_name: str) -> str:
    esc = html.escape
    rows = grouped(chain)
    trs = []
    for r in rows:
        e = r.sig.event
        cls = "crit" if e.rule_level >= 10 else ("hi" if r.important else "")
        trs.append(f"<tr class='{cls}'><td>{r.first:%H:%M:%S}</td><td>{esc(e.host)}</td><td>{esc(e.source)}</td>"
                   f"<td>{esc(e.principal or '')}</td><td>{esc(e.action)}{f' ×{r.count}' if r.count > 1 else ''}</td>"
                   f"<td><code>{esc(e.obj[:160])}</code></td><td>{esc(', '.join(r.sig.tactics))}</td>"
                   f"<td>{esc(_rule(r.sig))}</td><td>{esc(_why(r.sig))}</td></tr>")
    stages = "".join(f"<span class='stage'>{esc(t)}</span>" for t in sorted(chain.tactics, key=tactic_order))
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Chain {chain.chain_id} ({esc(run_name)})</title>
<style>{CSS}</style></head><body>
<h1>Chain {chain.chain_id} ({esc(run_name)}): score {chain.score}</h1>
<p><b>When:</b> {chain.start:%Y-%m-%d %H:%M:%S} to {chain.end:%H:%M:%S} UTC<br><b>Hosts:</b> {esc(', '.join(chain.hosts))}<br>
<b>Who:</b> {esc(', '.join(chain.principals) or '-')}<br><b>Sources:</b> {esc(', '.join(chain.sources))}<br>
<b>Techniques:</b> {esc(', '.join(chain.techniques) or '-')}<br><b>Score:</b> {chain.score} {esc(str(chain.score_parts))}</p>
<p>{stages}</p>
<table><tr><th>Time (UTC)</th><th>Host</th><th>Source</th><th>Who</th><th>What</th><th>Detail</th><th>Stage</th><th>Rule</th><th>Why flagged</th></tr>
{''.join(trs)}</table></body></html>
"""


def evaluation_md(results: list[Result], fp: list[tuple[str, int, float, float]], threshold: float) -> str:
    out = ["# chainhunt evaluation", "",
           f"Threshold: chains scoring **{threshold}** or more are reported.", "",
           "## Attack runs (model: all 3 baselines)", "",
           "| Run | Events | Wazuh alerts (L3+) | Signals | Chains reported | Alert reduction | Steps found (recall) | Steps in logs at all | Event precision |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        out.append(f"| {r.run} | {r.events:,} | {r.alerts:,} | {r.signals:,} | {r.chains_reported} | {r.reduction:,.0f}× | "
                   f"{len(r.steps_found)}/{r.steps} ({r.recall:.0%}) | {len(r.steps_visible)}/{r.steps} | {r.precision:.0%} |")
    for r in results:
        missed = [s for s in [*r.steps_visible] if s not in r.steps_found]
        invisible = r.steps - len(r.steps_visible)
        out.append("")
        out.append(f"**{r.run}:** labelled chains → reported chains: "
                   + ", ".join(f"{k} → {v or 'none'}" for k, v in r.labelled_chains.items())
                   + f". Missed but in the logs: {', '.join(missed) or 'none'}. Not in any log: {invisible}.")
    out += ["", "## Normal traffic (leave-one-out: each baseline against a model of the other two)", "",
            "| Baseline run | Hours | Chains reported (false positives) | Highest chain score |", "|---|---|---|---|"]
    for name, n, hours, top in fp:
        out.append(f"| {name} | {hours:.1f} | {n} | {top} |")
    return "\n".join(out) + "\n"
