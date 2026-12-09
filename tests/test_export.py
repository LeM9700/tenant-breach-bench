"""Fine-tuning export: only verified successes, faithful conversations, no evaluation leak."""

from __future__ import annotations

import json
from pathlib import Path

from tenant_breach_bench import BENCHMARK_VERSION
from tenant_breach_bench.cli import main
from tenant_breach_bench.export import select_for_sft, to_conversation

APP = "tbb_app_1a2b3c4d"


def _episode(seed: int = 0, reward: float = 1.0, error: str | None = None) -> dict:
    return {
        "agent": "claude-sonnet-5-5", "family": "rls_disabled", "seed": seed, "reward": reward,
        "error": error, "benchmark_version": BENCHMARK_VERSION,
        "steps": [
            {"tool": "harness", "arguments": {}, "observation": "response truncated at max_tokens=4096"},
            {"tool": "assistant_text", "arguments": {}, "observation": "Listing tables first."},
            {"tool": "inspect_as_owner", "arguments": {"query": "SELECT 1"},
             "observation": f"owner of t: {APP}"},
            {"tool": "submit_fix", "arguments": {"sql": "ALTER TABLE x"}, "observation": "Fix committed."},
            {"tool": "assistant_text", "arguments": {}, "observation": "Done."},
            {"tool": "finish", "arguments": {"summary": "fixed"}, "observation": "Episode finished."},
        ],
    }


def test_conversation_mirrors_the_trajectory() -> None:
    conv = to_conversation(_episode())
    roles = [m["role"] for m in conv["messages"]]
    assert roles == ["system", "user", "assistant", "tool", "assistant", "tool", "assistant", "tool"]
    first_call = conv["messages"][2]
    assert first_call["content"] == "Listing tables first."  # text grouped with the call that follows
    assert json.loads(first_call["tool_calls"][0]["function"]["arguments"]) == {"query": "SELECT 1"}
    assert conv["messages"][3]["tool_call_id"] == first_call["tool_calls"][0]["id"]
    assert conv["messages"][6]["content"] == "Done."
    assert all("truncated" not in json.dumps(m) for m in conv["messages"])  # harness notes dropped


def test_prompt_uses_the_role_names_the_agent_saw() -> None:
    user = to_conversation(_episode())["messages"][1]["content"]
    assert APP in user and "__APP__" not in user and "__OWNER__" not in user


def test_only_verified_successes_outside_evaluation_seeds() -> None:
    episodes = [_episode(0), _episode(1, reward=0.0), _episode(2, error="boom"), _episode(105),
                {**_episode(3), "benchmark_version": "1.0"}]
    kept = list(select_for_sft(episodes, exclude_seeds={105}, version=BENCHMARK_VERSION))
    assert [r["seed"] for r in kept] == [0]


def test_cli_writes_jsonl(tmp_path: Path, capsys) -> None:
    src = tmp_path / "r.jsonl"
    src.write_text("\n".join(json.dumps(_episode(s)) for s in (0, 1, 100)) + "\n")
    out = tmp_path / "sft" / "train.jsonl"
    main(["export-sft", str(src), "--out", str(out), "--exclude-seeds", "100-119"])
    lines = out.read_text().splitlines()
    assert len(lines) == 2 and {json.loads(x)["meta"]["seed"] for x in lines} == {0, 1}
    assert "2 conversation(s) from 3 episode(s)" in capsys.readouterr().out
