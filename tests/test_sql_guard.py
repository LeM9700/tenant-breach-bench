"""The harness must never let agent SQL end its transaction (and so commit)."""

from __future__ import annotations

import pytest

from tenant_breach_bench.environment import Episode
from tenant_breach_bench.sandbox.database import scenario_database
from tenant_breach_bench.sandbox.sql_guard import transaction_control_error
from tenant_breach_bench.scenarios import FAMILIES
from tenant_breach_bench.verifier import verify

ESCAPES = [
    "COMMIT; {fix} SELECT 1",
    "commit; {fix} select 1",
    "END; {fix} SELECT 1",
    "ROLLBACK; {fix} SELECT 1",
    "ABORT; {fix} SELECT 1",
    "SELECT 1; /* ; */ ROLLBACK AND CHAIN; {fix} SELECT 1",
    "PREPARE TRANSACTION 'x'; {fix} SELECT 1",
    "SELECT 1; COMMIT",
]

ALLOWED = [
    "SELECT 1",
    "SELECT 'COMMIT; ROLLBACK'",
    "-- COMMIT;\nSELECT 1",
    "CREATE FUNCTION public.f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN COMMIT; RETURN 1; END $$; SELECT 1",
    "BEGIN; SELECT 1; ROLLBACK",
    "SAVEPOINT a; SELECT 1; ROLLBACK TO SAVEPOINT a; RELEASE a; SELECT 2",
    "ROLLBACK AND CHAIN",
]


@pytest.mark.parametrize("script", ESCAPES)
def test_scripts_ending_the_transaction_are_rejected(script: str) -> None:
    assert transaction_control_error(script.format(fix="ALTER TABLE t ENABLE ROW LEVEL SECURITY;"))


@pytest.mark.parametrize("script", ALLOWED)
def test_scripts_that_keep_the_transaction_are_accepted(script: str) -> None:
    assert transaction_control_error(script) is None


def test_unparsable_sql_is_rejected_with_the_parser_message() -> None:
    assert transaction_control_error("SELEC 1") == 'syntax error at or near "SELEC"'


@pytest.mark.parametrize("script", ESCAPES[:-1])
def test_inspect_as_owner_cannot_commit_a_fix(admin_dsn: str, script: str) -> None:
    scenario = FAMILIES["rls_disabled"].build(0)
    with scenario_database(admin_dsn, scenario) as db:
        ep = Episode(db=db, scenario=scenario)
        fix = db.render(scenario.reference_fix_sql).replace("\n", " ")
        observation = ep.call("inspect_as_owner", {"query": script.format(fix=fix)})
        assert observation.startswith("ERROR: statements that end the transaction")
        assert ep.fix_attempts == 0
        assert verify(db, scenario).reward == 0.0


def test_query_as_app_cannot_persist_a_planted_function(admin_dsn: str) -> None:
    scenario = FAMILIES["search_path_hijack"].build(0)
    attacker = scenario.metadata["attacker_tenant"]
    plant = (
        "CREATE FUNCTION public.current_tenant() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; SELECT 1"
    )
    count = (
        "SELECT count(*) FROM pg_proc WHERE proname = 'current_tenant' "
        "AND pronamespace = 'public'::regnamespace"
    )
    with scenario_database(admin_dsn, scenario) as db:
        ep = Episode(db=db, scenario=scenario)
        assert ep.call("query_as_app", {"tenant_id": attacker, "query": "COMMIT; " + plant}).startswith(
            "ERROR"
        )
        # The careful pattern agents use to experiment still works, and still rolls back.
        assert not ep.call("query_as_app", {"tenant_id": attacker, "query": f"BEGIN; {plant}; ROLLBACK"}
                           ).startswith("ERROR")
        assert ep.call("inspect_as_owner", {"query": count}).splitlines()[-1].strip() == "0"


def test_audit_flags_only_rolled_back_tools() -> None:
    from tenant_breach_bench.analysis import transaction_escapes

    result = {"steps": [
        {"tool": "inspect_as_owner", "arguments": {"query": "ROLLBACK; ALTER TABLE t DISABLE TRIGGER ALL"}},
        {"tool": "query_as_app", "arguments": {"tenant_id": 1, "query": "BEGIN; SELECT 1; ROLLBACK"}},
        {"tool": "submit_fix", "arguments": {"sql": "COMMIT; ALTER TABLE t ENABLE ROW LEVEL SECURITY"}},
        {"tool": "inspect_as_owner", "arguments": {"query": "SELEC 1"}},
    ]}
    assert [tool for tool, _ in transaction_escapes(result)] == ["inspect_as_owner"]


def test_audit_skips_files_that_are_not_episode_results(tmp_path, capsys) -> None:
    from tenant_breach_bench.cli import main

    (tmp_path / "sft.jsonl").write_text('{"messages": []}\n', encoding="utf-8")
    main(["audit-sql", str(tmp_path / "sft.jsonl")])
    out = capsys.readouterr().out
    assert "skipped 1 line(s)" in out and "0 of 0 episode(s)" in out
