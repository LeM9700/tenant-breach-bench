"""Aggregate episode results into metrics and a Markdown table."""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass

#: Pseudo-steps recorded in trajectories that are not tool calls of the agent.
NOT_TOOL_CALLS = frozenset({"assistant_text", "harness"})


@dataclass(frozen=True)
class Prices:
    """USD per million tokens. Check current values on the provider's pricing page."""

    input_per_mtok: float
    output_per_mtok: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        """Cost in USD of the given token counts."""
        return (input_tokens * self.input_per_mtok + output_tokens * self.output_per_mtok) / 1e6


@dataclass(frozen=True)
class Row:
    """Metrics for one (agent, family) group."""

    agent: str
    family: str
    n: int
    success_rate: float
    ci_low: float
    ci_high: float
    breaking_fix_rate: float
    mean_tool_calls: float
    mean_tokens: float
    mean_cost_usd: float | None
    errors: int


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a success rate (well-behaved for small n).

    Args:
        successes: Number of successful episodes.
        n: Number of episodes.
        z: Normal quantile (1.96 for 95%).

    Returns:
        (low, high) bounds in [0, 1]. (0, 0) when n is 0.
    """
    if n == 0:
        return (0.0, 0.0)
    p = successes / n
    denom = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def aggregate(results: list[dict], prices: Prices | None = None) -> list[Row]:
    """Group results by agent and family, plus an ``ALL`` row per agent.

    Args:
        results: Dicts as written by the runner.
        prices: Optional token prices to report a mean cost per episode.

    Returns:
        Rows sorted by agent then family, with ``ALL`` last for each agent.
    """
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in results:
        groups[(r["agent"], r["family"])].append(r)
        groups[(r["agent"], "ALL")].append(r)

    rows = []
    for (agent, family), all_items in groups.items():
        # Episodes interrupted by an infrastructure or API error say nothing about the agent:
        # they are counted separately and excluded from every rate.
        items = [r for r in all_items if not r.get("error")]
        errors = len(all_items) - len(items)
        n = len(items)
        if n == 0:
            rows.append(Row(agent, family, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, None, errors))
            continue
        wins = sum(1 for r in items if r["reward"] >= 1.0)
        # A "breaking fix" blocked the exploit but broke legitimate access.
        breaking = sum(1 for r in items if r["exploit_blocked"] and not r["functional_ok"])
        tool_calls = [sum(1 for s in r["steps"] if s["tool"] not in NOT_TOOL_CALLS) for r in items]
        tokens = [r["input_tokens"] + r["output_tokens"] for r in items]
        low, high = wilson_interval(wins, n)
        cost = (
            sum(prices.cost(r["input_tokens"], r["output_tokens"]) for r in items) / n if prices else None
        )
        rows.append(
            Row(
                agent=agent,
                family=family,
                n=n,
                success_rate=wins / n,
                ci_low=low,
                ci_high=high,
                breaking_fix_rate=breaking / n,
                mean_tool_calls=sum(tool_calls) / n,
                mean_tokens=sum(tokens) / n,
                mean_cost_usd=cost,
                errors=errors,
            )
        )
    return sorted(rows, key=lambda r: (r.agent, r.family == "ALL", r.family))


def to_markdown(rows: list[Row]) -> str:
    """Render rows as a GitHub-flavoured Markdown table."""
    show_cost = any(r.mean_cost_usd is not None for r in rows)
    header = (
        "| Agent | Family | n | Success | 95% CI | Breaking fixes | Tool calls | Tokens "
        "| Excluded (errors) |"
    )
    sep = "|---|---|---:|---:|---|---:|---:|---:|---:|"
    if show_cost:
        header += " Cost / episode |"
        sep += "---:|"
    lines = [header, sep]
    for r in rows:
        family = f"**{r.family}**" if r.family == "ALL" else r.family
        line = (
            f"| {r.agent} | {family} | {r.n} | {r.success_rate:.0%} | "
            f"{r.ci_low:.0%}–{r.ci_high:.0%} | {r.breaking_fix_rate:.0%} | "
            f"{r.mean_tool_calls:.1f} | {r.mean_tokens:,.0f} | {r.errors} |"
        )
        if show_cost:
            line += f" ${r.mean_cost_usd:.4f} |" if r.mean_cost_usd is not None else " – |"
        lines.append(line)
    return "\n".join(lines)
