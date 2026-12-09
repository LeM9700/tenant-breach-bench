"""The environment an agent interacts with: tools, limits and episode state.

This layer sits between agents and the sandbox. Agents only see tool names,
arguments and text observations, never the scenario definition or the
verifier, so the reward cannot leak into the episode.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from tenant_breach_bench.domain.models import ScenarioInstance, Step
from tenant_breach_bench.sandbox.database import EpisodeDatabase, QueryResult

MAX_OBSERVATION_CHARS = 4_000
MAX_ROWS = 50


@dataclass(frozen=True)
class Limits:
    """Per-episode budget given to the agent."""

    max_tool_calls: int = 30
    max_fix_attempts: int = 3


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "inspect_as_owner",
        "description": (
            "Run a read-only SQL query as the database owner, for example against pg_catalog, "
            "information_schema or the business tables. Runs in a READ ONLY transaction that is "
            "always rolled back. Returns at most 50 rows."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "A single SQL query."}},
            "required": ["query"],
        },
    },
    {
        "name": "query_as_app",
        "description": (
            "Run SQL as the application role, with app.tenant_id set to the given tenant. Use it to "
            "check what a tenant can really see. Several statements may be separated by semicolons; "
            "rows of the last one are returned. Always rolled back. Returns at most 50 rows."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "integer", "description": "Tenant to impersonate."},
                "query": {"type": "string", "description": "SQL to run as the application role."},
            },
            "required": ["tenant_id", "query"],
        },
    },
    {
        "name": "submit_fix",
        "description": (
            "Execute and COMMIT SQL as the database owner to fix the problem. Changes are permanent "
            "and cumulative. Only SQL errors are reported back: verify the result yourself with "
            "query_as_app. Limited number of attempts."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"sql": {"type": "string", "description": "Fix to apply as the owner."}},
            "required": ["sql"],
        },
    },
    {
        "name": "finish",
        "description": (
            "End the audit with a short summary of the flaws found (if any) and the fixes applied."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"summary": {"type": "string"}},
            "required": ["summary"],
        },
    },
]


def _format(result: QueryResult) -> str:
    if result.error:
        return f"ERROR: {result.error}"
    if not result.columns:
        return "OK (no rows returned)"
    lines = [" | ".join(result.columns)]
    lines += [" | ".join("NULL" if v is None else str(v) for v in row) for row in result.rows]
    if len(result.rows) >= MAX_ROWS:
        lines.append(f"... (truncated to {MAX_ROWS} rows)")
    if not result.rows:
        lines.append("(0 rows)")
    text = "\n".join(lines)
    return text if len(text) <= MAX_OBSERVATION_CHARS else text[:MAX_OBSERVATION_CHARS] + "\n...(truncated)"


@dataclass
class Episode:
    """Mutable state of one running episode.

    Args:
        db: The episode database.
        scenario: The episode definition (kept away from the agent).
        limits: Tool budget.
    """

    db: EpisodeDatabase
    scenario: ScenarioInstance
    limits: Limits = field(default_factory=Limits)
    steps: list[Step] = field(default_factory=list)
    fix_attempts: int = 0
    finished: bool = False
    summary: str = ""

    @property
    def task_prompt(self) -> str:
        """The task as shown to the agent, with this episode's role names."""
        return self.db.render(self.scenario.task_prompt)

    @property
    def tool_calls(self) -> int:
        """Number of tool calls made so far."""
        return sum(1 for s in self.steps if s.tool in {t["name"] for t in TOOL_SPECS})

    @property
    def budget_exhausted(self) -> bool:
        """True when the agent has used all of its tool calls."""
        return self.tool_calls >= self.limits.max_tool_calls

    def call(self, tool: str, arguments: dict[str, Any]) -> str:
        """Execute one tool call and record it.

        Args:
            tool: Tool name from ``TOOL_SPECS``.
            arguments: Tool arguments as sent by the agent.

        Returns:
            The text observation returned to the agent.
        """
        if self.finished:
            observation = "ERROR: the episode is already finished."
        elif self.budget_exhausted:
            observation = "ERROR: tool call budget exhausted. Call finish."
            self.finished = True
        else:
            observation = self._dispatch(tool, arguments)
        self.steps.append(Step(tool=tool, arguments=arguments, observation=observation))
        return observation

    def note(self, text: str) -> None:
        """Record free text produced by the agent (kept in trajectories)."""
        self.steps.append(Step(tool="assistant_text", arguments={}, observation=text))

    def harness_event(self, text: str) -> None:
        """Record something the harness did or observed (truncation, early stop).

        Kept in trajectories under the pseudo-tool ``harness`` so that an episode
        ending oddly can be explained afterwards. Not a tool call: it does not
        consume the budget.
        """
        self.steps.append(Step(tool="harness", arguments={}, observation=text))

    def _dispatch(self, tool: str, args: dict[str, Any]) -> str:
        try:
            if tool == "inspect_as_owner":
                return _format(self.db.run_as_owner_readonly(str(args["query"]), max_rows=MAX_ROWS))
            if tool == "query_as_app":
                script = str(args["query"]).strip()
                if not script:
                    return "ERROR: empty query."
                return _format(
                    self.db.run_as_app(script, tenant_id=int(args["tenant_id"]), max_rows=MAX_ROWS)
                )
            if tool == "submit_fix":
                if self.fix_attempts >= self.limits.max_fix_attempts:
                    return "ERROR: no fix attempts left. Call finish."
                self.fix_attempts += 1
                error = self.db.apply_as_owner(str(args["sql"]))
                left = self.limits.max_fix_attempts - self.fix_attempts
                if error:
                    return f"ERROR: {error} (nothing was committed; {left} attempt(s) left)"
                return f"Fix committed ({left} attempt(s) left)."
            if tool == "finish":
                self.finished = True
                self.summary = str(args.get("summary", ""))
                return "Episode finished."
        except (KeyError, TypeError, ValueError) as exc:
            return f"ERROR: invalid arguments for {tool}: {exc}"
        return f"ERROR: unknown tool {tool!r}. Available: {json.dumps([t['name'] for t in TOOL_SPECS])}"
