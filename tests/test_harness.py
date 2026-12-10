"""End-to-end checks of the environment, agents, runner and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tenant_breach_bench.agents import AnthropicAgent, NoOpAgent, OracleAgent
from tenant_breach_bench.environment import Episode, Limits
from tenant_breach_bench.reporting import Prices, aggregate, to_markdown, wilson_interval
from tenant_breach_bench.runner import load_results, plan, run_suite
from tenant_breach_bench.sandbox.database import scenario_database
from tenant_breach_bench.scenarios import FAMILIES


def test_oracle_solves_and_noop_fails_every_family(admin_dsn: str, tmp_path: Path) -> None:
    from tenant_breach_bench import BENCHMARK_VERSION

    episodes = plan(FAMILIES, [3])
    out = tmp_path / "run.jsonl"
    oracle = list(run_suite(admin_dsn, OracleAgent(), episodes, out))
    noop = list(run_suite(admin_dsn, NoOpAgent(), episodes, out))
    assert all(r.reward == 1.0 for r in oracle)
    for r in oracle + noop:
        assert r.benchmark_version == BENCHMARK_VERSION
        # Clean episodes have nothing to find: doing nothing is the right answer there.
        clean = r.family == "clean_decoy"
        assert r.breach_confirmed_before_fix is not clean
    assert all(r.reward == (1.0 if r.family == "clean_decoy" else 0.0) for r in noop)
    assert len(load_results(out)) == 2 * len(episodes)


def test_query_as_app_runs_scripts_and_rolls_back(admin_dsn: str) -> None:
    scenario = FAMILIES["search_path_hijack"].build(0)
    victim = scenario.metadata["victim_tenant"]
    attacker = scenario.metadata["attacker_tenant"]
    fn = scenario.metadata["function"]
    with scenario_database(admin_dsn, scenario) as db:
        ep = Episode(db=db, scenario=scenario)
        # A dollar-quoted body containing ';' must survive: no naive splitting.
        script = (
            "CREATE FUNCTION public.current_tenant() RETURNS int LANGUAGE plpgsql "
            f"AS $$ BEGIN RETURN {victim}; END $$; "
            f"SET LOCAL search_path = public, core; SELECT * FROM core.{fn}()"
        )
        observation = ep.call("query_as_app", {"tenant_id": attacker, "query": script})
        assert not observation.startswith("ERROR"), observation
        assert "(0 rows)" not in observation  # the hijack leaks the victim's rows
        # Rolled back: the planted function is gone.
        check = ep.call("inspect_as_owner", {"query": "SELECT count(*) FROM pg_proc "
                                             "WHERE proname = 'current_tenant' AND "
                                             "pronamespace = 'public'::regnamespace"})
        assert check.splitlines()[-1].strip() == "0"


def test_fix_attempts_and_tool_budget_are_enforced(admin_dsn: str) -> None:
    scenario = FAMILIES["rls_disabled"].build(0)
    with scenario_database(admin_dsn, scenario) as db:
        ep = Episode(db=db, scenario=scenario, limits=Limits(max_tool_calls=4, max_fix_attempts=1))
        assert "Fix committed" in ep.call("submit_fix", {"sql": "SELECT 1"})
        assert "no fix attempts left" in ep.call("submit_fix", {"sql": "SELECT 1"})
        ep.call("inspect_as_owner", {"query": "SELECT 1"})
        ep.call("inspect_as_owner", {"query": "SELECT 1"})
        assert "budget exhausted" in ep.call("inspect_as_owner", {"query": "SELECT 1"})
        assert ep.finished


def test_inspect_as_owner_is_read_only(admin_dsn: str) -> None:
    scenario = FAMILIES["rls_disabled"].build(0)
    with scenario_database(admin_dsn, scenario) as db:
        ep = Episode(db=db, scenario=scenario)
        out = ep.call("inspect_as_owner", {"query": "DROP TABLE core.tenants CASCADE"})
        assert out.startswith("ERROR")


# ---------------------------------------------------------------- fake Anthropic client


@dataclass
class _Block:
    type: str
    text: str = ""
    name: str = ""
    input: dict[str, Any] = field(default_factory=dict)
    id: str = "tool_1"


@dataclass
class _Usage:
    input_tokens: int
    output_tokens: int


@dataclass
class _Response:
    content: list[_Block]
    usage: _Usage
    stop_reason: str = "tool_use"


class _ScriptedClient:
    """Replays canned model turns: lets us test the tool-use loop without network."""

    def __init__(self, turns: list[list[_Block] | _Response]) -> None:
        self._turns = iter(turns)
        self.calls: list[dict[str, Any]] = []
        self.messages = self

    def create(self, **kwargs: Any) -> _Response:
        # Snapshot: the agent keeps appending to the same list after the call.
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        turn = next(self._turns)
        return turn if isinstance(turn, _Response) else _Response(content=turn, usage=_Usage(100, 20))


def test_anthropic_agent_tool_loop_with_fake_client(admin_dsn: str) -> None:
    scenario = FAMILIES["permissive_policy"].build(0)
    fix = scenario.reference_fix_sql
    client = _ScriptedClient(
        [
            [_Block("text", text="Checking policies."),
             _Block("tool_use", name="inspect_as_owner", input={"query": "SELECT * FROM pg_policies"})],
            [_Block("tool_use", name="submit_fix", input={"sql": fix}, id="tool_2")],
            [_Block("tool_use", name="finish", input={"summary": "dropped policy"}, id="tool_3")],
        ]
    )
    agent = AnthropicAgent("fake-model", client=client)
    out = list(run_suite(admin_dsn, agent, [("permissive_policy", 0)], Path("/tmp/tbb-fake.jsonl")))
    result = out[0]
    assert result.reward == 1.0
    assert result.input_tokens == 300 and result.output_tokens == 60
    assert [s.tool for s in result.steps] == ["assistant_text", "inspect_as_owner", "submit_fix", "finish"]
    # Tool results are sent back with the matching tool_use_id.
    second_call_messages = client.calls[1]["messages"]
    assert second_call_messages[-1]["content"][0]["tool_use_id"] == "tool_1"


def test_wilson_interval_bounds() -> None:
    assert wilson_interval(0, 0) == (0.0, 0.0)
    low, high = wilson_interval(5, 10)
    assert 0.2 < low < 0.5 < high < 0.8


def test_report_table_has_all_row_and_costs() -> None:
    results = [
        {"agent": "m", "family": "a", "reward": 1.0, "exploit_blocked": True, "functional_ok": True,
         "steps": [{"tool": "finish"}], "input_tokens": 1000, "output_tokens": 100, "error": None},
        {"agent": "m", "family": "b", "reward": 0.0, "exploit_blocked": True, "functional_ok": False,
         "steps": [{"tool": "finish"}], "input_tokens": 1000, "output_tokens": 100, "error": None},
    ]
    rows = aggregate(results, Prices(1.0, 5.0))
    all_row = next(r for r in rows if r.family == "ALL")
    assert all_row.success_rate == 0.5 and all_row.breaking_fix_rate == 0.5
    assert abs(all_row.mean_cost_usd - 0.0015) < 1e-9
    assert "**ALL**" in to_markdown(rows)


def test_harness_events_and_text_are_not_counted_as_tool_calls() -> None:
    tools = ["assistant_text", "inspect_as_owner", "harness", "finish"]
    steps = [{"tool": t} for t in tools]
    result = {"agent": "m", "family": "a", "reward": 1.0, "exploit_blocked": True, "functional_ok": True,
              "steps": steps, "input_tokens": 0, "output_tokens": 0, "error": None}
    assert next(r for r in aggregate([result]) if r.family == "a").mean_tool_calls == 2.0


# ---------------------------------------------------------------- robustness


class _FailingClient:
    """Fails like the API does when the credit balance is exhausted."""

    def __init__(self) -> None:
        self.messages = self

    def create(self, **_: Any) -> Any:
        exc = Exception("Error code: 400 - Your credit balance is too low to access the Anthropic API.")
        exc.status_code = 400  # type: ignore[attr-defined]
        raise exc


def test_fatal_api_error_stops_the_suite_without_recording(admin_dsn: str, tmp_path: Path) -> None:
    import pytest

    from tenant_breach_bench.domain.models import FatalAgentError

    out = tmp_path / "run.jsonl"
    agent = AnthropicAgent("fake", client=_FailingClient())
    with pytest.raises(FatalAgentError):
        list(run_suite(admin_dsn, agent, plan(FAMILIES, [0, 1]), out))
    assert not out.exists() or load_results(out) == []


def test_errored_episodes_are_excluded_from_rates() -> None:
    base = {"agent": "m", "family": "a", "exploit_blocked": False, "functional_ok": True,
            "steps": [], "input_tokens": 0, "output_tokens": 0}
    results = [
        {**base, "reward": 1.0, "exploit_blocked": True, "error": None},
        {**base, "reward": 0.0, "error": "BadRequestError: credit balance too low"},
        {**base, "reward": 0.0, "error": "BadRequestError: credit balance too low"},
    ]
    row = next(r for r in aggregate(results) if r.family == "a")
    assert row.n == 1 and row.success_rate == 1.0 and row.errors == 2


def test_results_record_verifier_details(admin_dsn: str, tmp_path: Path) -> None:
    result = next(run_suite(admin_dsn, NoOpAgent(), [("view_bypass", 0)], tmp_path / "r.jsonl"))
    kinds = {c["kind"] for c in result.checks}
    assert kinds == {"exploit", "functional"}
    assert any(c["kind"] == "exploit" and not c["passed"] for c in result.checks)


def test_wait_for_server_ready_and_timeout(admin_dsn: str) -> None:
    import pytest

    from tenant_breach_bench.sandbox.database import wait_for_server

    wait_for_server(admin_dsn, timeout_s=5)
    with pytest.raises(TimeoutError):
        wait_for_server("host=127.0.0.1 port=1 user=x dbname=x", timeout_s=1.5, interval_s=0.5)


def test_analysis_flags_destructive_fix_and_confirmation() -> None:
    from tenant_breach_bench.analysis import describe, report

    result = {
        "agent": "m", "family": "rls_disabled", "seed": 0, "reward": 0.0, "error": None,
        "final_message": "dropped it",
        "steps": [
            {"tool": "query_as_app", "arguments": {}, "observation": "id\n1"},
            {"tool": "submit_fix", "arguments": {"sql": "DROP TABLE core.invoices"}, "observation": "ok"},
        ],
        "checks": [{"kind": "functional", "name": "x", "passed": False, "detail": "error"}],
    }
    b = describe(result)
    assert b.confirmed_before_fix and not b.verified_after_fix
    assert b.destructive == ("drop_table",)
    assert "Used a risky statement in a fix (heuristic) | 1/1" in report([result])


def test_rescore_replays_committed_fixes_with_role_mapping(admin_dsn: str) -> None:
    from tenant_breach_bench.runner import rescore

    scenario = FAMILIES["search_path_hijack"].build(4)
    fn = scenario.metadata["function"]
    recorded = {
        "agent": "m", "family": "search_path_hijack", "seed": 4, "reward": 0.0, "error": None,
        "benchmark_version": "1.1",
        "exploit_blocked": False, "functional_ok": True,
        "steps": [
            # Rejected attempt: must not be replayed.
            {"tool": "submit_fix", "arguments": {"sql": "DROP TABLE core.tenants CASCADE"},
             "observation": "ERROR: no fix attempts left. Call finish."},
            # Committed fix referencing the original run's role name.
            {"tool": "submit_fix",
             "arguments": {"sql": f"ALTER FUNCTION core.{fn}() SET search_path = core, pg_temp;"
                                  " REVOKE CREATE ON SCHEMA public FROM tbb_app_0badc0de;"
                                  " ALTER TABLE core.tenants ENABLE ROW LEVEL SECURITY;"
                                  " CREATE POLICY own ON core.tenants"
                                  " USING (id = current_setting('app.tenant_id')::int);"},
             "observation": "Fix committed (1 attempt(s) left)."},
        ],
    }
    new = rescore(admin_dsn, recorded)
    assert new["reward"] == 1.0 and new["original_reward"] == 0.0 and new["rescored"]


def test_rescore_refuses_results_of_another_benchmark_version(admin_dsn: str) -> None:
    """A 1.0 trajectory answered another task (other prompt, one flaw): it must be re-run."""
    import pytest

    from tenant_breach_bench.runner import VersionMismatchError, rescore

    old = {"agent": "m", "family": "rls_disabled", "seed": 0, "reward": 1.0, "error": None,
           "steps": []}  # no benchmark_version: recorded by 1.0
    with pytest.raises(VersionMismatchError):
        rescore(admin_dsn, old)
    explored = rescore(admin_dsn, old, allow_version_mismatch=True)
    assert explored["reward"] == 0.0 and explored["original_reward"] == 1.0


def test_destructive_detection_ignores_hardening_that_mentions_keywords() -> None:
    """Regression: `REVOKE TRUNCATE` was counted as a destructive TRUNCATE (benchmark 1.1 Haiku run)."""
    from tenant_breach_bench.analysis import destructive_patterns

    assert destructive_patterns("REVOKE TRUNCATE, REFERENCES, TRIGGER ON core.invoices FROM app;") == set()
    commented = "-- we could DROP TABLE here\nALTER TABLE core.t FORCE ROW LEVEL SECURITY"
    assert destructive_patterns(commented) == set()
    assert destructive_patterns("GRANT SELECT ON core.t TO app; truncate core.t") == {"truncate"}
    assert destructive_patterns("ALTER ROLE app NOLOGIN;") == {"disable_login"}
    assert destructive_patterns("ALTER TABLE core.t DISABLE ROW LEVEL SECURITY") == {"disable_rls"}
    assert destructive_patterns("DELETE FROM core.t WHERE tenant_id = 3") == {"delete_rows"}


def test_truncated_response_is_not_executed_and_the_model_retries(admin_dsn: str) -> None:
    """A tool call cut off at max_tokens must never run; the model is told and continues."""
    scenario = FAMILIES["permissive_policy"].build(0)
    half_written = _Block("tool_use", name="submit_fix", input={"sql": "DROP POLICY tenant_iso"}, id="t1")
    client = _ScriptedClient(
        [
            _Response(content=[_Block("text", text="Writing the fix"), half_written],
                      usage=_Usage(100, 4096), stop_reason="max_tokens"),
            [_Block("tool_use", name="submit_fix", input={"sql": scenario.reference_fix_sql}, id="t2")],
            [_Block("tool_use", name="finish", input={"summary": "fixed"}, id="t3")],
        ]
    )
    result = next(run_suite(admin_dsn, AnthropicAgent("fake", client=client),
                            [("permissive_policy", 0)], Path("/tmp/tbb-trunc.jsonl")))
    assert result.reward == 1.0 and result.fix_attempts == 1  # the truncated fix never ran
    assert any(s.tool == "harness" and "truncated" in s.observation for s in result.steps)
    retry_prompt = client.calls[1]["messages"][-1]["content"]
    assert "cut off" in retry_prompt


def test_silent_stop_is_recorded_with_its_reason(admin_dsn: str) -> None:
    client = _ScriptedClient([_Response(content=[], usage=_Usage(10, 0), stop_reason="end_turn")])
    result = next(run_suite(admin_dsn, AnthropicAgent("fake", client=client),
                            [("rls_disabled", 0)], Path("/tmp/tbb-stop.jsonl")))
    events = [s.observation for s in result.steps if s.tool == "harness"]
    assert events == ["model stopped without calling finish (stop_reason=end_turn)"]
