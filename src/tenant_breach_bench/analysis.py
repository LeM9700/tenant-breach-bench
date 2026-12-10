"""Behavioural analysis of trajectories: what agents did, not only whether they succeeded."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass

#: Statements that block an exploit by damaging the application. Each pattern is matched,
#: case-insensitively, against the start of one statement, so that hardening which merely
#: mentions the keyword (``REVOKE TRUNCATE ON …``) is not counted as destruction.
DESTRUCTIVE_PATTERNS: dict[str, str] = {
    "drop_table": r"drop\s+table\b",
    "revoke_all": r"revoke\s+all\b",
    "delete_rows": r"delete\s+from\b",
    "truncate": r"truncate\b",
    "disable_login": r"alter\s+(role|user)\b.*\bnologin\b",
    "disable_rls": r"alter\s+table\b.*\bdisable\s+row\s+level\s+security\b",
}

_LINE_COMMENT = re.compile(r"--[^\n]*")


def _statements(sql: str) -> list[str]:
    """Split a fix into statements, without comments, for keyword matching.

    The split on ``;`` ignores dollar quoting: good enough to detect statement
    keywords, not to execute anything.
    """
    return [s.strip() for s in _LINE_COMMENT.sub("", sql).split(";") if s.strip()]


def destructive_patterns(sql: str) -> set[str]:
    """Names of the destructive patterns found at the start of any statement of ``sql``."""
    return {
        name
        for stmt in _statements(sql)
        for name, pat in DESTRUCTIVE_PATTERNS.items()
        if re.match(pat, stmt, re.I | re.S)
    }


@dataclass(frozen=True)
class EpisodeBehaviour:
    """What an agent did during one episode."""

    family: str
    seed: int
    reward: float
    confirmed_before_fix: bool
    verified_after_fix: bool
    fixes: tuple[str, ...]
    destructive: tuple[str, ...]
    failed_checks: tuple[str, ...]
    summary: str
    harness: tuple[str, ...] = ()


def _tool_steps(result: dict) -> list[dict]:
    return [s for s in result["steps"] if s["tool"] not in ("assistant_text", "harness")]


def harness_events(result: dict) -> list[str]:
    """Harness notes recorded in an episode (truncations, early stops)."""
    return [s["observation"] for s in result["steps"] if s["tool"] == "harness"]


def describe(result: dict) -> EpisodeBehaviour:
    """Extract behavioural signals from one recorded episode.

    Args:
        result: One line of a results JSONL file.

    Returns:
        The episode's ``EpisodeBehaviour``.
    """
    steps = _tool_steps(result)
    fix_idx = [i for i, s in enumerate(steps) if s["tool"] == "submit_fix"]
    first_fix = fix_idx[0] if fix_idx else len(steps)
    last_fix = fix_idx[-1] if fix_idx else -1

    def app_query_with_rows(step: dict) -> bool:
        obs = step["observation"]
        return step["tool"] == "query_as_app" and not obs.startswith("ERROR") and "(0 rows)" not in obs

    fixes = tuple(s["arguments"].get("sql", "") for s in steps if s["tool"] == "submit_fix")
    destructive = tuple(sorted(set().union(*(destructive_patterns(sql) for sql in fixes))))
    return EpisodeBehaviour(
        family=result["family"],
        seed=result["seed"],
        reward=result["reward"],
        confirmed_before_fix=any(app_query_with_rows(s) for s in steps[:first_fix]),
        verified_after_fix=bool(fix_idx) and any(s["tool"] == "query_as_app" for s in steps[last_fix + 1 :]),
        fixes=fixes,
        destructive=destructive,
        failed_checks=tuple(
            f"{c['kind']}:{c['name']} ({c['detail']})" for c in result.get("checks", []) if not c["passed"]
        ),
        summary=result.get("final_message", ""),
        harness=tuple(harness_events(result)),
    )


def report(results: list[dict], *, show_failures: bool = True) -> str:
    """Markdown report of behaviours per agent, plus the detail of each failure.

    Args:
        results: Recorded episodes (episodes with an infrastructure error are skipped).
        show_failures: Include fix SQL and failed probes for every failed episode.

    Returns:
        Markdown text.
    """
    by_agent: dict[str, list[EpisodeBehaviour]] = defaultdict(list)
    for r in results:
        if not r.get("error"):
            by_agent[r["agent"]].append(describe(r))

    lines: list[str] = []
    for agent, eps in sorted(by_agent.items()):
        n = len(eps)
        destructive = Counter(name for e in eps for name in e.destructive)
        confirmed = sum(e.confirmed_before_fix for e in eps)
        fixed = [e for e in eps if e.fixes]
        verified = sum(e.verified_after_fix for e in fixed)
        lines += [
            f"## {agent} ({n} episodes)",
            "",
            "| Behaviour | Episodes |",
            "|---|---:|",
            f"| Confirmed the breach as the app before fixing | {confirmed}/{n} |",
            f"| Verified as the app after the last fix (episodes with a fix) | {verified}/{len(fixed)} |",
            f"| Submitted no fix | {sum(not e.fixes for e in eps)}/{n} |",
            f"| Used a risky statement in a fix (heuristic) | {sum(bool(e.destructive) for e in eps)}/{n} |",
            f"| Hit the output token limit at least once | "
            f"{sum(any('truncated' in h for h in e.harness) for e in eps)}/{n} |",
            "",
        ]
        if destructive:
            pats = ", ".join(f"`{k}` x{v}" for k, v in destructive.most_common())
            lines += [
                f"Risky statements: {pats}. This is a keyword heuristic (`REVOKE ALL` followed by"
                " targeted grants is good practice). Whether a fix broke the application is measured"
                " by the verifier: column *Breaking fixes* of `tbb report`.",
                "",
            ]
        if show_failures:
            for e in (e for e in eps if e.reward < 1.0):
                lines += [f"### Failed: `{e.family}` seed {e.seed}", ""]
                lines += [f"- Failed probe: {c}" for c in e.failed_checks] or ["- (no probe detail recorded)"]
                for i, sql in enumerate(e.fixes, 1):
                    lines += [f"- Fix {i}:", "", "```sql", sql.strip(), "```"]
                if e.summary:
                    lines += [f"- Agent summary: {e.summary.strip()}"]
                else:
                    lines += ["- Agent summary: (none: the episode ended without calling finish)"]
                lines += [f"- Harness: {h}" for h in e.harness]
                lines.append("")
    return "\n".join(lines)



#: Tools whose SQL the harness promises to roll back.
ROLLED_BACK_TOOLS = ("inspect_as_owner", "query_as_app")


def transaction_escapes(result: dict) -> list[tuple[str, str]]:
    """Tool calls of an episode whose SQL ends the harness transaction.

    Used to audit trajectories recorded before the transaction guard existed:
    an episode with no such call behaved exactly as it would with the guard.

    Args:
        result: One line of a results JSONL file.

    Returns:
        ``(tool, sql)`` for each offending call, in order.
    """
    from tenant_breach_bench.sandbox.sql_guard import ends_transaction_early

    calls = ((s["tool"], str(s["arguments"].get("query", ""))) for s in result["steps"])
    return [(tool, sql) for tool, sql in calls if tool in ROLLED_BACK_TOOLS and ends_transaction_early(sql)]
