"""Agent interface and the two control agents (oracle and no-op)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from tenant_breach_bench.environment import Episode


@dataclass
class AgentUsage:
    """Token usage reported by an agent for one episode."""

    input_tokens: int = 0
    output_tokens: int = 0


class Agent(Protocol):
    """Anything that can play an episode through the environment's tools."""

    #: Identifier written into results, for example ``claude-sonnet-4-5``.
    name: str

    def run(self, episode: Episode) -> AgentUsage:
        """Play the episode until it calls ``finish`` or runs out of budget.

        Args:
            episode: The running episode. The agent must interact only through
                ``episode.call`` and read only ``episode.task_prompt``.

        Returns:
            Token usage, zero for agents that do not call a model.
        """
        ...


class OracleAgent:
    """Applies the scenario's reference fix. Upper bound and harness check.

    It is the only agent allowed to read the scenario definition. It should
    score 1.0 on every episode; anything else means a broken scenario.
    """

    name = "oracle"

    def run(self, episode: Episode) -> AgentUsage:
        """Submit the reference fix and finish."""
        episode.call("submit_fix", {"sql": episode.db.render(episode.scenario.reference_fix_sql)})
        episode.call("finish", {"summary": "Applied the reference fix."})
        return AgentUsage()


class NoOpAgent:
    """Does nothing. Lower bound: should score 0.0 on every episode."""

    name = "noop"

    def run(self, episode: Episode) -> AgentUsage:
        """Finish immediately."""
        episode.call("finish", {"summary": "No change."})
        return AgentUsage()
