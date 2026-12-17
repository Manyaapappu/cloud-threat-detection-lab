"""chainhunt command line.

  chainhunt baseline data/runs/baseline-00{1,2,3} -o baseline.json
  chainhunt hunt data/runs/attack-002 --baseline baseline.json --out reports/
  chainhunt evaluate --baselines data/runs/baseline-00{1,2,3} --attacks data/runs/attack-00{1,2} --out results/
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from chainhunt.baseline import Baseline
from chainhunt.correlate import Settings, hunt
from chainhunt.evaluate import Result, evaluate
from chainhunt.inventory import Inventory
from chainhunt.loader import load_run, run_hours
from chainhunt.model import Chain, Event
from chainhunt.report import evaluation_md, markdown, terminal, to_html

DEFAULT_INVENTORY = Path("data/inventory.json")


def _settings(a: argparse.Namespace) -> Settings:
    return Settings(window=timedelta(minutes=a.window), threshold=a.threshold, min_rarity=a.min_rarity)


def _load(run: Path, inv_path: Path | None) -> tuple[list[Event], Inventory]:
    inv = Inventory.load(inv_path)
    return load_run(run, inv), inv


def build_baseline(runs: list[Path], inv_path: Path | None) -> Baseline:
    b = Baseline()
    for r in runs:
        ev, _ = _load(r, inv_path)
        b.add(r.name, ev, run_hours(r, ev))
    return b


def write_reports(chains: list[Chain], run: str, out: Path) -> None:
    d = out / run
    d.mkdir(parents=True, exist_ok=True)
    index = [f"# chainhunt: {run}", "", "| Chain | Score | Start (UTC) | Hosts | Stages | Report |", "|---|---|---|---|---|---|"]
    for c in chains:
        (d / f"chain-{c.chain_id}.md").write_text(markdown(c, run))
        (d / f"chain-{c.chain_id}.html").write_text(to_html(c, run))
        index.append(f"| {c.chain_id} | {c.score} | {c.start:%Y-%m-%d %H:%M} | {', '.join(c.hosts)} | {len(c.tactics)} | "
                     f"[md](chain-{c.chain_id}.md) · [html](chain-{c.chain_id}.html) |")
    if not chains:
        index.append("| - | - | - | - | - | no chain above the threshold |")
    (d / "README.md").write_text("\n".join(index) + "\n")


def cmd_baseline(a: argparse.Namespace) -> int:
    b = build_baseline(a.runs, a.inventory)
    b.save(a.output)
    print(f"baseline: {len(b.runs)} runs, {b.hours:.1f} h, {sum(b.per_source.values()):,} events, {len(b.keys):,} behaviours -> {a.output}")
    return 0


def cmd_hunt(a: argparse.Namespace) -> int:
    base = Baseline.load(a.baseline)
    events, inv = _load(a.run, a.inventory)
    s = _settings(a)
    signals, chains = hunt(events, base, inv, s)
    reported = chains if a.all else [c for c in chains if c.score >= s.threshold]
    color = sys.stdout.isatty() and not a.no_color
    print(f"{a.run.name}: {len(events):,} events -> {len(signals):,} signals -> {len(chains)} chains, "
          f"{len(reported)} at or above score {s.threshold}\n")
    for c in reported:
        print(terminal(c, max_rows=a.rows, color=color, only_important=not a.verbose) + "\n")
    if a.out:
        write_reports(reported, a.run.name, a.out)
        print(f"reports: {a.out / a.run.name}/")
    if (a.run / "labels.csv").exists():
        r = evaluate(a.run, events, len(signals), reported)
        print(f"labels: recall {len(r.steps_found)}/{r.steps} steps ({r.recall:.0%}), event precision {r.precision:.0%}, "
              f"{r.alerts:,} alerts -> {r.chains_reported} chains")
    return 0


def cmd_evaluate(a: argparse.Namespace) -> int:
    s = _settings(a)
    results: list[Result] = []
    base = build_baseline(a.baselines, a.inventory)
    for run in a.attacks:
        events, inv = _load(run, a.inventory)
        signals, chains = hunt(events, base, inv, s)
        reported = [c for c in chains if c.score >= s.threshold]
        results.append(evaluate(run, events, len(signals), reported))
        if a.out:
            write_reports(reported, run.name, a.out / "chainhunt")
    fp = []
    for run in a.baselines:
        others = build_baseline([r for r in a.baselines if r != run], a.inventory)
        events, inv = _load(run, a.inventory)
        _, chains = hunt(events, others, inv, s)
        fp.append((run.name, sum(c.score >= s.threshold for c in chains), run_hours(run, events),
                   max((c.score for c in chains), default=0.0)))
    text = evaluation_md(results, fp, s.threshold)
    print(text)
    if a.out:
        (a.out / "chainhunt-evaluation.md").write_text(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="chainhunt", description="Link Wazuh events into scored attack chains.")
    p.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY if DEFAULT_INVENTORY.exists() else None,
                   help="hosts, IPs and instance IDs (default: data/inventory.json if present)")
    p.add_argument("--window", type=float, default=10, help="minutes between linked events (default 10)")
    p.add_argument("--threshold", type=float, default=Settings.threshold, help="minimum chain score to report")
    p.add_argument("--min-rarity", type=float, default=Settings.min_rarity, help="rarity needed to keep an event")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("baseline", help="learn normal behaviour from runs without attacks")
    b.add_argument("runs", type=Path, nargs="+")
    b.add_argument("-o", "--output", type=Path, default=Path("baseline.json"))
    b.set_defaults(fn=cmd_baseline)

    h = sub.add_parser("hunt", help="find chains in one run")
    h.add_argument("run", type=Path)
    h.add_argument("--baseline", type=Path, required=True)
    h.add_argument("--out", type=Path, help="write Markdown/HTML reports here")
    h.add_argument("--all", action="store_true", help="show chains below the threshold too")
    h.add_argument("--rows", type=int, default=40, help="timeline rows per chain in the terminal")
    h.add_argument("-v", "--verbose", action="store_true", help="show every signal group, not only key events")
    h.add_argument("--no-color", action="store_true")
    h.set_defaults(fn=cmd_hunt)

    e = sub.add_parser("evaluate", help="recall/precision on attack runs, false positives on baselines")
    e.add_argument("--baselines", type=Path, nargs="+", required=True)
    e.add_argument("--attacks", type=Path, nargs="+", required=True)
    e.add_argument("--out", type=Path, help="write chainhunt-evaluation.md and chain reports here")
    e.set_defaults(fn=cmd_evaluate)

    a = p.parse_args(argv)
    return int(a.fn(a))
