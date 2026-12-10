"""The JSON suite read by the Rust MCP server."""

from __future__ import annotations

import json

import pytest

from tenant_breach_bench import BENCHMARK_VERSION
from tenant_breach_bench.domain.models import Check
from tenant_breach_bench.environment import TOOL_SPECS
from tenant_breach_bench.scenarios import FAMILIES
from tenant_breach_bench.suite import SUITE_FORMAT, _check, build_suite


def test_suite_carries_episodes_in_order_and_what_the_agent_is_shown() -> None:
    suite = json.loads(json.dumps(build_suite([("view_bypass", 2), ("clean_decoy", 0)])))
    assert suite["suite_format"] == SUITE_FORMAT
    assert suite["benchmark_version"] == BENCHMARK_VERSION
    assert [t["name"] for t in suite["tools"]] == [t["name"] for t in TOOL_SPECS]
    assert suite["limits"]["max_tool_calls"] == 30 and suite["limits"]["max_rows"] == 50
    assert [(e["family"], e["seed"]) for e in suite["episodes"]] == [("view_bypass", 2), ("clean_decoy", 0)]
    episode = suite["episodes"][0]
    scenario = FAMILIES["view_bypass"].build(2)
    assert episode["setup_sql"] == scenario.setup_sql  # placeholders left for the server to render
    assert suite["placeholders"]["app"] in episode["setup_sql"]
    assert len(episode["exploit_checks"]) == len(scenario.exploit_checks)
    assert all(c["expect_rows"] is not None for c in episode["functional_checks"])
    assert all(c["expect_rows"] is None for c in episode["exploit_checks"])


def test_probes_with_parameters_are_refused() -> None:
    with pytest.raises(ValueError, match="parameters"):
        _check(Check(name="p", tenant_id=1, sql="SELECT %s", params=(1,)))
