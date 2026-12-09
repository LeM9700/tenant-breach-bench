"""The OpenAI-compatible agent drives episodes like the Claude agent, with a fake server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tenant_breach_bench.agents import OpenAICompatAgent
from tenant_breach_bench.agents.openai_compat_agent import to_openai_tools
from tenant_breach_bench.environment import TOOL_SPECS
from tenant_breach_bench.runner import run_suite
from tenant_breach_bench.scenarios import FAMILIES


def _reply(calls: list[tuple[str, Any]] | None = None, text: str = "", finish: str = "tool_calls") -> dict:
    tool_calls = [
        {"id": f"c{i}", "type": "function",
         "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}
        for i, (name, args) in enumerate(calls or [])
    ]
    message: dict[str, Any] = {"role": "assistant", "content": text}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {"choices": [{"message": message, "finish_reason": finish}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 10}}


class _FakeServer:
    def __init__(self, replies: list[dict]) -> None:
        self._replies = iter(replies)
        self.requests: list[dict] = []

    def __call__(self, body: dict) -> dict:
        self.requests.append(json.loads(json.dumps(body)))  # deep snapshot
        return next(self._replies)


def _run(admin_dsn: str, family: str, server: _FakeServer, tmp_path: Path):
    agent = OpenAICompatAgent("fake-qwen", transport=server)
    return next(run_suite(admin_dsn, agent, [(family, 0)], tmp_path / "r.jsonl"))


def test_tools_are_converted_one_to_one() -> None:
    tools = to_openai_tools(TOOL_SPECS)
    assert [t["function"]["name"] for t in tools] == [s["name"] for s in TOOL_SPECS]
    assert all(t["type"] == "function" and t["function"]["parameters"]["type"] == "object" for t in tools)


def test_solves_an_episode_and_counts_tokens(admin_dsn: str, tmp_path: Path) -> None:
    fix = FAMILIES["permissive_policy"].build(0).reference_fix_sql
    server = _FakeServer([
        _reply([("inspect_as_owner", {"query": "SELECT policyname FROM pg_policies"})], text="Looking."),
        _reply([("submit_fix", {"sql": fix})]),
        _reply([("finish", {"summary": "fixed both"})]),
    ])
    result = _run(admin_dsn, "permissive_policy", server, tmp_path)
    assert result.reward == 1.0
    assert (result.input_tokens, result.output_tokens) == (150, 30)
    # The observation goes back as a tool message bound to its call id, system prompt first.
    second = server.requests[1]["messages"]
    assert second[0]["role"] == "system"
    assert second[-1] == {"role": "tool", "tool_call_id": "c0", "content": second[-1]["content"]}
    assert server.requests[0]["temperature"] == 0.0


def test_malformed_arguments_become_an_observation_not_a_crash(admin_dsn: str, tmp_path: Path) -> None:
    server = _FakeServer([
        _reply([("query_as_app", '{"query": "SELECT 1"')]),  # truncated JSON, common with small models
        _reply([("finish", {"summary": "gave up"})]),
    ])
    result = _run(admin_dsn, "rls_disabled", server, tmp_path)
    assert result.error is None and result.reward == 0.0
    events = [s.observation for s in result.steps if s.tool == "harness"]
    assert events and "malformed tool arguments for query_as_app" in events[0]
    assert "malformed" in server.requests[1]["messages"][-1]["content"]


def test_length_cutoff_is_never_executed(admin_dsn: str, tmp_path: Path) -> None:
    scenario = FAMILIES["permissive_policy"].build(0)
    server = _FakeServer([
        _reply([("submit_fix", {"sql": "DROP POLICY"})], finish="length"),
        _reply([("submit_fix", {"sql": scenario.reference_fix_sql})]),
        _reply([("finish", {"summary": "ok"})]),
    ])
    result = _run(admin_dsn, "permissive_policy", server, tmp_path)
    assert result.reward == 1.0 and result.fix_attempts == 1
    assert "cut off" in server.requests[1]["messages"][-1]["content"]


def test_plain_text_answer_ends_the_episode_with_a_reason(admin_dsn: str, tmp_path: Path) -> None:
    server = _FakeServer([_reply(text="I think it is fine.", finish="stop")])
    result = _run(admin_dsn, "rls_disabled", server, tmp_path)
    assert [s.tool for s in result.steps] == ["assistant_text", "harness"]
    assert "finish_reason=stop" in result.steps[-1].observation
