"""An agent backed by a Claude model through the Anthropic Messages API (tool use)."""

from __future__ import annotations

from typing import Any

from tenant_breach_bench.agents.base import AgentUsage
from tenant_breach_bench.domain.models import FatalAgentError
from tenant_breach_bench.environment import TOOL_SPECS, Episode

#: Substrings of API error messages that no retry can fix.
FATAL_MARKERS = ("credit balance", "invalid x-api-key", "authentication", "permission")


def _is_fatal(exc: Exception) -> bool:
    status = getattr(exc, "status_code", None)
    if status in (401, 403):
        return True
    return status == 400 and any(m in str(exc).lower() for m in FATAL_MARKERS)

SYSTEM_PROMPT = (
    "You are a careful database security engineer. Work step by step: inspect, form a hypothesis, "
    "confirm it with a query run as the application role, then fix it with the smallest change that "
    "blocks the breach and keeps legitimate access working. Verify your fix before finishing."
)


class AnthropicAgent:
    """Plays an episode with a Claude model and the environment's tools.

    Args:
        model: Anthropic model id, for example ``claude-sonnet-4-5``.
        max_tokens: Output token cap per model call.
        client: Optional pre-built ``anthropic.Anthropic`` client (tests inject a fake).
    """

    def __init__(self, model: str, *, max_tokens: int = 2048, client: Any | None = None) -> None:
        if client is None:
            import anthropic  # imported lazily so the package works without an API key

            # The SDK retries rate limits and overloads with backoff.
            client = anthropic.Anthropic(max_retries=6)
        self._client = client
        self.model = model
        self.name = model
        self._max_tokens = max_tokens

    def run(self, episode: Episode) -> AgentUsage:
        """Loop: call the model, execute its tool calls, feed observations back.

        Stops when the model calls ``finish``, stops calling tools, or the
        episode's tool budget is exhausted.
        """
        usage = AgentUsage()
        messages: list[dict[str, Any]] = [{"role": "user", "content": episode.task_prompt}]

        while not episode.finished:
            try:
                response = self._client.messages.create(
                    model=self.model,
                    max_tokens=self._max_tokens,
                    system=SYSTEM_PROMPT,
                    tools=TOOL_SPECS,
                    messages=messages,
                )
            except Exception as exc:
                if _is_fatal(exc):
                    raise FatalAgentError(str(exc)) from exc
                raise
            usage.input_tokens += response.usage.input_tokens
            usage.output_tokens += response.usage.output_tokens
            messages.append({"role": "assistant", "content": response.content})

            tool_results = []
            for block in response.content:
                if block.type == "text" and block.text.strip():
                    episode.note(block.text)
                elif block.type == "tool_use":
                    observation = episode.call(block.name, dict(block.input))
                    tool_results.append(
                        {"type": "tool_result", "tool_use_id": block.id, "content": observation}
                    )

            if not tool_results:
                break  # the model answered without using a tool: treat as done
            if episode.budget_exhausted and not episode.finished:
                episode.finished = True
                break
            messages.append({"role": "user", "content": tool_results})

        return usage
