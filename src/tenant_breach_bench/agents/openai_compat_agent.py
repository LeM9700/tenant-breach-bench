"""An agent backed by any OpenAI-compatible chat endpoint with tool calling.

Targets local open models (Ollama, vLLM, llama.cpp server), so that the same
episodes measure the model we intend to fine-tune. Uses only the standard
library: no extra dependency, and the HTTP call is injectable for tests.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from tenant_breach_bench.agents.anthropic_agent import (
    MAX_TRUNCATION_RETRIES,
    SYSTEM_PROMPT,
    TRUNCATION_NOTICE,
)
from tenant_breach_bench.agents.base import AgentUsage
from tenant_breach_bench.domain.models import FatalAgentError
from tenant_breach_bench.environment import TOOL_SPECS, Episode

#: Sends one chat-completions request body, returns the decoded JSON response.
Transport = Callable[[dict[str, Any]], dict[str, Any]]


def to_openai_tools(specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert the environment's tool specs (Anthropic format) to OpenAI function tools."""
    return [
        {
            "type": "function",
            "function": {
                "name": spec["name"],
                "description": spec["description"],
                "parameters": spec["input_schema"],
            },
        }
        for spec in specs
    ]


def http_transport(
    base_url: str, api_key: str | None = None, timeout_s: float = 600.0, retries: int = 3
) -> Transport:
    """Build a transport that POSTs to ``{base_url}/chat/completions``.

    Args:
        base_url: For example ``http://localhost:11434/v1`` (Ollama).
        api_key: Optional bearer token (local servers usually need none).
        timeout_s: Per-request timeout; local generation on a small GPU is slow.
        retries: Attempts on connection errors and 5xx responses.

    Returns:
        A callable taking a request body and returning the decoded response.
    """
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    def send(body: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(body).encode()
        for attempt in range(retries):
            request = urllib.request.Request(url, data=data, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=timeout_s) as response:
                    return json.loads(response.read())
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode(errors="replace")[:300]
                if exc.code < 500:
                    # 4xx (unknown model, bad request) will not fix itself.
                    raise FatalAgentError(f"HTTP {exc.code} from {url}: {detail}") from exc
                if attempt == retries - 1:
                    raise
            except urllib.error.URLError as exc:
                if attempt == retries - 1:
                    raise FatalAgentError(f"cannot reach {url}: {exc.reason}") from exc
            time.sleep(2**attempt)
        raise AssertionError("unreachable")

    return send


class OpenAICompatAgent:
    """Plays an episode with a model served behind an OpenAI-compatible API.

    The loop mirrors :class:`AnthropicAgent`: same system prompt, same tools,
    same handling of truncated responses, so scores are comparable across
    providers. Unlike Claude, small models sometimes emit malformed tool
    arguments: those are returned to the model as an error observation (and
    recorded) instead of crashing the episode.

    Args:
        model: Model name as the server knows it, for example ``qwen2.5:7b-instruct``.
        base_url: Server URL, for example ``http://localhost:11434/v1``.
        max_tokens: Output token cap per call.
        temperature: Sampling temperature; 0 by default for reproducible baselines.
        transport: Optional injected transport (tests use a fake).
    """

    def __init__(
        self,
        model: str,
        *,
        base_url: str = "http://localhost:11434/v1",
        max_tokens: int = 4096,
        temperature: float = 0.0,
        api_key: str | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.model = model
        self.name = model
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._send = transport or http_transport(base_url, api_key)
        self._tools = to_openai_tools(TOOL_SPECS)

    def run(self, episode: Episode) -> AgentUsage:
        """Loop: call the model, execute its tool calls, feed observations back."""
        usage = AgentUsage()
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": episode.task_prompt},
        ]
        truncations = 0

        while not episode.finished:
            response = self._send(
                {
                    "model": self.model,
                    "messages": messages,
                    "tools": self._tools,
                    "max_tokens": self._max_tokens,
                    "temperature": self._temperature,
                }
            )
            tokens = response.get("usage") or {}
            usage.input_tokens += int(tokens.get("prompt_tokens") or 0)
            usage.output_tokens += int(tokens.get("completion_tokens") or 0)
            choice = response["choices"][0]
            message = choice.get("message") or {}
            finish_reason = choice.get("finish_reason")
            text = (message.get("content") or "").strip()
            calls = message.get("tool_calls") or []

            if finish_reason == "length":
                truncations += 1
                episode.harness_event(f"response truncated at max_tokens={self._max_tokens}")
                if text:
                    episode.note(text)
                if truncations > MAX_TRUNCATION_RETRIES:
                    episode.harness_event("stopped: too many truncated responses")
                    break
                messages.append({"role": "assistant", "content": text or "(truncated)"})
                messages.append({"role": "user", "content": TRUNCATION_NOTICE})
                continue

            if text:
                episode.note(text)
            messages.append({"role": "assistant", "content": message.get("content"), "tool_calls": calls}
                            if calls else {"role": "assistant", "content": message.get("content") or ""})

            for i, call in enumerate(calls):
                fn = call.get("function") or {}
                call_id = call.get("id") or f"call_{len(episode.steps)}_{i}"
                try:
                    raw = fn.get("arguments") or "{}"
                    args = raw if isinstance(raw, dict) else json.loads(raw)
                    if not isinstance(args, dict):
                        raise ValueError("arguments must be a JSON object")
                    observation = episode.call(str(fn.get("name")), args)
                except (ValueError, json.JSONDecodeError) as exc:
                    observation = f"ERROR: malformed tool arguments ({exc}). Send a valid JSON object."
                    episode.harness_event(f"malformed tool arguments for {fn.get('name')}: {exc}")
                messages.append({"role": "tool", "tool_call_id": call_id, "content": observation})
                if episode.finished:
                    break

            if not calls:
                episode.harness_event(
                    f"model stopped without calling finish (finish_reason={finish_reason})"
                )
                break
            if episode.budget_exhausted and not episode.finished:
                episode.finished = True
                break

        return usage
