"""Turn recorded episodes into supervised fine-tuning data.

Each successful episode becomes one chat conversation in the OpenAI "messages"
format with tool calls, which TRL's ``SFTTrainer`` and most chat templates
accept: system prompt, task prompt, then the agent's actions and the
environment's observations, exactly as the agent saw them.

Only verified successes are exported (reward 1, no harness error), so the
student model never imitates a trajectory the verifier rejected. Evaluation
seeds must stay out of the training set: see ``exclude_seeds``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from typing import Any

from tenant_breach_bench.agents.anthropic_agent import SYSTEM_PROMPT
from tenant_breach_bench.agents.openai_compat_agent import to_openai_tools
from tenant_breach_bench.environment import TOOL_SPECS
from tenant_breach_bench.scenarios import FAMILIES
from tenant_breach_bench.scenarios.base import APP, OWNER

_APP_ROLE = re.compile(r"tbb_app_[0-9a-f]{8}")
_OWNER_ROLE = re.compile(r"tbb_owner_[0-9a-f]{8}")


def _role_names(result: dict) -> tuple[str, str]:
    """Recover the episode's role names from its trajectory, to render the task prompt.

    The prompt is stored with placeholders; the agent saw it with the real
    per-episode role names. Placeholders are used if no name was observed.
    """
    text = json.dumps(result["steps"])
    app = _APP_ROLE.search(text)
    owner = _OWNER_ROLE.search(text)
    return (app.group(0) if app else "tbb_app_00000000", owner.group(0) if owner else "tbb_owner_00000000")


def to_conversation(result: dict) -> dict[str, Any]:
    """Convert one recorded episode into a chat conversation with tool calls.

    Consecutive tool calls are grouped under the assistant text that precedes
    them, which mirrors how the agent produced them. ``harness`` steps
    (truncations, early stops) are bookkeeping, not agent behaviour, and are
    left out.

    Args:
        result: One line of a results JSONL file.

    Returns:
        ``{"messages": [...], "tools": [...], "meta": {...}}``.
    """
    app, owner = _role_names(result)
    prompt = FAMILIES[result["family"]].build(result["seed"]).task_prompt
    prompt = prompt.replace(APP, app).replace(OWNER, owner)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]
    pending_text: str | None = None
    call_index = 0

    for step in result["steps"]:
        tool = step["tool"]
        if tool == "harness":
            continue
        if tool == "assistant_text":
            if pending_text is not None:  # two texts in a row: the first stood alone
                messages.append({"role": "assistant", "content": pending_text})
            pending_text = step["observation"]
            continue
        call_id = f"call_{call_index}"
        call_index += 1
        messages.append(
            {
                "role": "assistant",
                "content": pending_text or "",
                "tool_calls": [
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {"name": tool, "arguments": json.dumps(step["arguments"])},
                    }
                ],
            }
        )
        pending_text = None
        messages.append({"role": "tool", "tool_call_id": call_id, "content": str(step["observation"])})

    if pending_text is not None:
        messages.append({"role": "assistant", "content": pending_text})
    return {
        "messages": messages,
        "tools": to_openai_tools(TOOL_SPECS),
        "meta": {
            "source_agent": result.get("agent"),
            "family": result["family"],
            "seed": result["seed"],
            "benchmark_version": result.get("benchmark_version") or "1.0",
        },
    }


def select_for_sft(
    results: Iterable[dict], *, exclude_seeds: set[int] = frozenset(), version: str | None = None
) -> Iterator[dict]:
    """Keep verified successes, outside the evaluation seeds, of one benchmark version.

    Args:
        results: Recorded episodes.
        exclude_seeds: Seeds reserved for evaluation; never trained on.
        version: If set, only episodes of this benchmark version.

    Yields:
        Episodes fit for imitation.
    """
    for r in results:
        if r.get("reward") != 1.0 or r.get("error"):
            continue
        if r["seed"] in exclude_seeds:
            continue
        if version and (r.get("benchmark_version") or "1.0") != version:
            continue
        yield r
