"""Command line interface of ``tbb``: ``list``, ``run``, ``report``, ``analyze``, ``rescore``, and more."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from tenant_breach_bench.domain.models import FatalAgentError
from tenant_breach_bench.environment import Limits
from tenant_breach_bench.reporting import Prices, aggregate, to_markdown
from tenant_breach_bench.runner import load_results, plan, run_suite
from tenant_breach_bench.scenarios import FAMILIES, families_in


def _parse_seeds(spec: str) -> list[int]:
    """Parse ``"0-9"``, ``"3"`` or ``"1,4,7"`` into a list of seeds."""
    seeds: list[int] = []
    for part in spec.split(","):
        if "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            seeds.extend(range(start, end + 1))
        elif part.strip():
            seeds.append(int(part))
    return seeds


def _build_agent(args: argparse.Namespace):
    from tenant_breach_bench.agents import AnthropicAgent, NoOpAgent, OpenAICompatAgent, OracleAgent

    if args.agent == "oracle":
        return OracleAgent()
    if args.agent == "noop":
        return NoOpAgent()
    if not args.model:
        sys.exit(f"--model is required with --agent {args.agent}")
    if args.agent == "openai-compat":
        return OpenAICompatAgent(
            args.model,
            base_url=args.base_url,
            temperature=args.temperature,
            api_key=os.environ.get("TBB_OPENAI_API_KEY"),
        )
    return AnthropicAgent(args.model)


def _prices(args: argparse.Namespace) -> Prices | None:
    if args.price_in is None or args.price_out is None:
        return None
    return Prices(args.price_in, args.price_out)


def cmd_list(_: argparse.Namespace) -> None:
    """Print the available scenario families."""
    for name, family in FAMILIES.items():
        print(f"{name:20} {family.tier:5} {family.description}")


def cmd_run(args: argparse.Namespace) -> None:
    """Run a suite of episodes and print a summary."""
    try:
        families = families_in(args.tier) if args.families == "all" else args.families.split(",")
    except ValueError as exc:
        sys.exit(str(exc))
    unknown = [f for f in families if f not in FAMILIES]
    if unknown:
        sys.exit(f"Unknown families: {unknown}. See `tbb list`.")
    episodes = plan(families, _parse_seeds(args.seeds))
    limits = Limits(max_tool_calls=args.max_tool_calls, max_fix_attempts=args.max_fix_attempts)
    prices = _prices(args)

    n_seeds = len(episodes) // len(families)
    print(f"{len(episodes)} episode(s): {len(families)} family(ies) x {n_seeds} seed(s)")
    print(f"agent={args.agent} model={args.model or '-'} max_tool_calls={limits.max_tool_calls}")
    if args.dry_run:
        if prices:
            # Rough upper bound: every call re-sends a growing context of ~3k tokens on average.
            worst = prices.cost(limits.max_tool_calls * 3_000, limits.max_tool_calls * 400)
            print(f"Worst case ~${worst:.3f} per episode, ~${worst * len(episodes):.2f} total.")
        print("Dry run: nothing executed.")
        return

    dsn = args.admin_dsn or os.environ.get("TBB_ADMIN_DSN")
    if not dsn:
        sys.exit("Set --admin-dsn or TBB_ADMIN_DSN (a PostgreSQL 15+ role with CREATEDB and CREATEROLE).")

    def over_budget(done) -> bool:
        if not (prices and args.budget_usd):
            return False
        spent = sum(prices.cost(r.input_tokens, r.output_tokens) for r in done)
        if spent >= args.budget_usd:
            print(f"Budget reached (${spent:.2f} >= ${args.budget_usd:.2f}), stopping.")
            return True
        return False

    from tenant_breach_bench.sandbox.database import wait_for_server

    print("Waiting for PostgreSQL...", end=" ", flush=True)
    wait_for_server(dsn)
    print("ready.")

    agent = _build_agent(args)
    out = Path(args.out)
    try:
        for r in run_suite(dsn, agent, episodes, out, limits=limits, should_stop=over_budget):
            mark = "PASS" if r.reward >= 1.0 else ("ERR " if r.error else "fail")
            print(
                f"[{mark}] {r.family:20} seed={r.seed:<4} fixes={r.fix_attempts} "
                f"steps={len(r.steps):<3} {r.duration_s:>6.1f}s" + (f"  error={r.error}" if r.error else "")
            )
    except FatalAgentError as exc:
        print(f"\nStopped: fatal API error, the interrupted episode was not recorded.\n  {exc}")
    print()
    print(to_markdown(aggregate(load_results(out), prices)))


def cmd_report(args: argparse.Namespace) -> None:
    """Print a Markdown table for one or more results files."""
    results = [r for path in args.files for r in load_results(Path(path))]
    print(to_markdown(aggregate(results, _prices(args))))


def cmd_rescore(args: argparse.Namespace) -> None:
    """Re-verify recorded episodes with the current verifier (no model calls)."""
    import json

    from tenant_breach_bench.runner import VersionMismatchError, rescore
    from tenant_breach_bench.sandbox.database import wait_for_server

    dsn = args.admin_dsn or os.environ.get("TBB_ADMIN_DSN")
    if not dsn:
        sys.exit("Set --admin-dsn or TBB_ADMIN_DSN.")
    wait_for_server(dsn)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    changed = 0
    with out.open("w", encoding="utf-8") as fh:
        for r in load_results(Path(args.file)):
            if r.get("error"):
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                continue
            try:
                new = rescore(dsn, r, allow_version_mismatch=args.allow_version_mismatch)
            except VersionMismatchError as exc:
                sys.exit(f"{args.file}: {exc}. Use --allow-version-mismatch for exploration only.")
            if new["reward"] != r["reward"]:
                changed += 1
                print(f"{r['family']:20} seed={r['seed']:<4} {r['reward']:.0f} -> {new['reward']:.0f}")
            fh.write(json.dumps(new, ensure_ascii=False) + "\n")
    print(f"{changed} episode(s) changed. Written to {out}.")


def cmd_analyze(args: argparse.Namespace) -> None:
    """Print a behavioural analysis (confirmation, verification, destructive fixes, failures)."""
    from tenant_breach_bench.analysis import report as behaviour_report

    results = [r for path in args.files for r in load_results(Path(path))]
    print(behaviour_report(results, show_failures=not args.no_failures))


def _parse_seed_set(spec: str) -> set[int]:
    """Parse ``"100-119,200"`` into a set of seeds (empty string → empty set)."""
    seeds: set[int] = set()
    for part in filter(None, spec.split(",")):
        lo, _, hi = part.partition("-")
        seeds.update(range(int(lo), int(hi or lo) + 1))
    return seeds


def cmd_export_sft(args: argparse.Namespace) -> None:
    """Write verified successful trajectories as chat conversations for fine-tuning."""
    from collections import Counter

    from tenant_breach_bench import BENCHMARK_VERSION
    from tenant_breach_bench.export import select_for_sft, to_conversation

    results = [r for path in args.files for r in load_results(Path(path))]
    excluded = _parse_seed_set(args.exclude_seeds)
    kept = list(select_for_sft(results, exclude_seeds=excluded, version=BENCHMARK_VERSION))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for r in kept:
            fh.write(json.dumps(to_conversation(r), ensure_ascii=False) + "\n")
    by_family = Counter(r["family"] for r in kept)
    print(f"{len(kept)} conversation(s) from {len(results)} episode(s) written to {out}")
    for family, n in sorted(by_family.items()):
        print(f"  {family:20} {n}")
    if excluded:
        print(f"Seeds held out for evaluation: {args.exclude_seeds}")


def cmd_export_suite(args: argparse.Namespace) -> None:
    """Write episodes as a JSON suite for other harnesses (the Rust MCP server)."""
    from tenant_breach_bench.suite import build_suite

    try:
        families = families_in(args.tier) if args.families == "all" else args.families.split(",")
    except ValueError as exc:
        sys.exit(str(exc))
    unknown = [f for f in families if f not in FAMILIES]
    if unknown:
        sys.exit(f"Unknown families: {unknown}. See `tbb list`.")
    suite = build_suite(plan(families, _parse_seeds(args.seeds)))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(suite, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    n = len(suite["episodes"])
    print(f"{n} episode(s) written to {out}. It holds the answers: keep it from the agent.")


def cmd_audit_sql(args: argparse.Namespace) -> None:
    """List recorded tool calls that ended the harness transaction (rolled-back tools only)."""
    from tenant_breach_bench.analysis import transaction_escapes

    flagged = 0
    total = 0
    for path in args.files:
        records = load_results(Path(path))
        episodes = [r for r in records if isinstance(r, dict) and "steps" in r]
        if len(episodes) < len(records):
            # e.g. results/sft-train.jsonl (chat messages): not episode results.
            print(f"{path}: skipped {len(records) - len(episodes)} line(s) that are not episode results")
        for r in episodes:
            total += 1
            escapes = transaction_escapes(r)
            if not escapes:
                continue
            flagged += 1
            print(f"{path}: {r['family']} seed={r['seed']} reward={r['reward']:.0f}")
            for tool, query in escapes:
                print(f"    {tool}: {' '.join(query.split())[:160]}")
    print(f"{flagged} of {total} episode(s) used transaction control in a rolled-back tool.")
    if flagged:
        sys.exit(1)


def main(argv: list[str] | None = None) -> None:
    """Entry point of the ``tbb`` command."""
    parser = argparse.ArgumentParser(prog="tbb", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="list scenario families").set_defaults(func=cmd_list)

    run = sub.add_parser("run", help="run episodes")
    run.add_argument("--agent", choices=["anthropic", "openai-compat", "oracle", "noop"], default="anthropic")
    run.add_argument("--model", help="model id, required with --agent anthropic or openai-compat")
    run.add_argument("--base-url", default=os.environ.get("TBB_OPENAI_BASE_URL", "http://localhost:11434/v1"),
                     help="OpenAI-compatible endpoint for --agent openai-compat (default: local Ollama)")
    run.add_argument("--temperature", type=float, default=0.0,
                     help="sampling temperature for --agent openai-compat (default 0)")
    run.add_argument("--families", default="all", help="comma-separated, or 'all' (every family of --tier)")
    run.add_argument("--tier", default="core", choices=["core", "hard", "all"],
                     help="families used by --families all (default: core)")
    run.add_argument("--seeds", default="0-4", help="for example 0-9 or 1,4,7")
    run.add_argument("--out", default="results/run.jsonl")
    run.add_argument("--admin-dsn")
    run.add_argument("--max-tool-calls", type=int, default=30)
    run.add_argument("--max-fix-attempts", type=int, default=3)
    run.add_argument("--dry-run", action="store_true", help="print the plan and cost bound only")
    run.add_argument("--budget-usd", type=float, help="stop once this spend is reached")
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", help="summarise results files")
    report.add_argument("files", nargs="+")
    report.set_defaults(func=cmd_report)

    rescore_p = sub.add_parser("rescore", help="re-verify recorded episodes with the current verifier")
    rescore_p.add_argument("file")
    rescore_p.add_argument("--out", required=True)
    rescore_p.add_argument("--admin-dsn")
    rescore_p.add_argument("--allow-version-mismatch", action="store_true",
                           help="rescore results of another benchmark version (exploration only)")
    rescore_p.set_defaults(func=cmd_rescore)

    analyze = sub.add_parser("analyze", help="behavioural analysis of trajectories")
    analyze.add_argument("files", nargs="+")
    analyze.add_argument("--no-failures", action="store_true", help="hide per-failure details")
    analyze.set_defaults(func=cmd_analyze)

    export = sub.add_parser("export-sft", help="export verified successes as fine-tuning conversations")
    export.add_argument("files", nargs="+")
    export.add_argument("--out", required=True, help="output JSONL (one conversation per line)")
    export.add_argument("--exclude-seeds", default="", help="seeds kept for evaluation, e.g. 100-119")
    export.set_defaults(func=cmd_export_sft)

    suite = sub.add_parser("export-suite", help="write episodes as JSON for the Rust MCP server")
    suite.add_argument("--families", default="all", help="comma-separated, or 'all' (every family of --tier)")
    suite.add_argument("--tier", default="all", choices=["core", "hard", "all"])
    suite.add_argument("--seeds", default="0-9")
    suite.add_argument("--out", required=True)
    suite.set_defaults(func=cmd_export_suite)

    audit = sub.add_parser("audit-sql", help="find recorded SQL that ended the harness transaction")
    audit.add_argument("files", nargs="+")
    audit.set_defaults(func=cmd_audit_sql)

    for p in (run, report):
        p.add_argument("--price-in", type=float, help="USD per million input tokens")
        p.add_argument("--price-out", type=float, help="USD per million output tokens")

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
