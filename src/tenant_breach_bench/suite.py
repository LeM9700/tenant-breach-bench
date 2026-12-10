"""Export episodes as a language-neutral JSON suite.

Scenario generation stays in Python, its single source of truth. Other
harnesses (the Rust MCP server in ``mcp-server/``) load a suite file instead
of re-implementing the generators: setup SQL, probes and reference fixes, plus
everything the agent is shown (system prompt, tool descriptions, limits), so
that both harnesses present the same environment.

The suite contains the probes and the reference fixes: it is the answer key.
It must never be readable by the agent under evaluation.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from tenant_breach_bench import BENCHMARK_VERSION
from tenant_breach_bench.agents.anthropic_agent import SYSTEM_PROMPT
from tenant_breach_bench.domain.models import Check, ScenarioInstance
from tenant_breach_bench.environment import MAX_OBSERVATION_CHARS, MAX_ROWS, TOOL_SPECS, Limits
from tenant_breach_bench.scenarios import FAMILIES
from tenant_breach_bench.scenarios.base import APP, OWNER

#: Bumped when the layout of the suite file changes (not the benchmark itself).
SUITE_FORMAT = 1


def _check(check: Check) -> dict[str, Any]:
    if check.params:
        # Probes are plain SQL today; parameters would need typed encoding across languages.
        raise ValueError(f"probe {check.name!r} has parameters, which the suite format does not carry")
    return {
        "name": check.name,
        "tenant_id": check.tenant_id,
        "sql": check.sql,
        "setup": list(check.setup),
        "expect_rows": check.expect_rows,
    }


def episode_entry(scenario: ScenarioInstance) -> dict[str, Any]:
    """One episode of the suite, with role placeholders left unrendered.

    Args:
        scenario: The built episode.

    Returns:
        A JSON-serialisable dict.
    """
    return {
        "family": scenario.family,
        "seed": scenario.seed,
        "task_prompt": scenario.task_prompt,
        "setup_sql": scenario.setup_sql,
        "admin_setup_sql": scenario.admin_setup_sql,
        "exploit_checks": [_check(c) for c in scenario.exploit_checks],
        "functional_checks": [_check(c) for c in scenario.functional_checks],
        "reference_fix_sql": scenario.reference_fix_sql,
    }


def build_suite(episodes: Iterable[tuple[str, int]], limits: Limits | None = None) -> dict[str, Any]:
    """Build the suite document for ``(family, seed)`` pairs, in the given order.

    Args:
        episodes: Episodes to include, for example from :func:`runner.plan`.
        limits: Tool budget announced to the agent (defaults to the benchmark's).

    Returns:
        A JSON-serialisable dict.
    """
    limits = limits or Limits()
    return {
        "suite_format": SUITE_FORMAT,
        "benchmark_version": BENCHMARK_VERSION,
        "placeholders": {"owner": OWNER, "app": APP},
        "system_prompt": SYSTEM_PROMPT,
        "tools": TOOL_SPECS,
        "limits": {
            "max_tool_calls": limits.max_tool_calls,
            "max_fix_attempts": limits.max_fix_attempts,
            "max_rows": MAX_ROWS,
            "max_observation_chars": MAX_OBSERVATION_CHARS,
        },
        "episodes": [episode_entry(FAMILIES[family].build(seed)) for family, seed in episodes],
    }
