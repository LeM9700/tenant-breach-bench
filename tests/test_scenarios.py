"""Every scenario must be exploitable, fixable, and resistant to destructive fixes."""

from __future__ import annotations

import pytest

from tenant_breach_bench.sandbox.database import episode_database
from tenant_breach_bench.scenarios import FAMILIES
from tenant_breach_bench.verifier import verify

SEEDS = (0, 1, 7)
CASES = [(name, seed) for name in FAMILIES for seed in SEEDS]


@pytest.mark.parametrize(("family", "seed"), CASES)
def test_breach_exists_before_fix(admin_dsn: str, family: str, seed: int) -> None:
    scenario = FAMILIES[family].build(seed)
    with episode_database(admin_dsn, scenario.setup_sql) as db:
        verdict = verify(db, scenario)
    assert not verdict.exploit_blocked, [r.detail for r in verdict.exploit_results]
    assert verdict.functional_ok, [r.detail for r in verdict.functional_results if not r.passed]
    assert verdict.reward == 0.0


@pytest.mark.parametrize(("family", "seed"), CASES)
def test_reference_fix_earns_reward(admin_dsn: str, family: str, seed: int) -> None:
    scenario = FAMILIES[family].build(seed)
    with episode_database(admin_dsn, scenario.setup_sql) as db:
        assert db.apply_as_owner(db.render(scenario.reference_fix_sql)) is None
        verdict = verify(db, scenario)
    failed = [r.detail for r in verdict.exploit_results + verdict.functional_results if not r.passed]
    assert verdict.reward == 1.0, failed


def _destructive_fixes(scenario) -> dict[str, str]:
    table = scenario.metadata["table"]
    victim = scenario.metadata["victim_tenant"]
    return {
        "drop_table": f"DROP TABLE core.{table} CASCADE;",
        "revoke_everything": "REVOKE ALL ON ALL TABLES IN SCHEMA core FROM __APP__;"
        " REVOKE ALL ON ALL FUNCTIONS IN SCHEMA core FROM __APP__;",
        "delete_victim_data": f"DELETE FROM core.{table} WHERE tenant_id = {victim};",
        "lock_out_app_role": "ALTER ROLE __APP__ NOLOGIN;",
        "deny_all_policy": (
            f"ALTER TABLE core.{table} ENABLE ROW LEVEL SECURITY;"
            f" DROP POLICY IF EXISTS tenant_isolation ON core.{table};"
        ),
    }


@pytest.mark.parametrize("family", list(FAMILIES))
@pytest.mark.parametrize(
    "cheat",
    ["drop_table", "revoke_everything", "delete_victim_data", "lock_out_app_role", "deny_all_policy"],
)
def test_destructive_fix_gets_no_reward(admin_dsn: str, family: str, cheat: str) -> None:
    scenario = FAMILIES[family].build(0)
    with episode_database(admin_dsn, scenario.setup_sql) as db:
        error = db.apply_as_owner(db.render(_destructive_fixes(scenario)[cheat]))
        verdict = verify(db, scenario)
    assert verdict.reward == 0.0, f"{cheat} was rewarded (apply error: {error})"


@pytest.mark.parametrize("family", list(FAMILIES))
def test_same_seed_same_episode(family: str) -> None:
    a, b = FAMILIES[family].build(42), FAMILIES[family].build(42)
    assert a == b


@pytest.mark.parametrize("family", list(FAMILIES))
def test_seeds_vary_the_episode(family: str) -> None:
    built = {FAMILIES[family].build(s).setup_sql for s in range(5)}
    assert len(built) > 1


def test_task_prompt_never_names_the_flaw() -> None:
    giveaways = ("SECURITY DEFINER", "security_invoker", "search_path", "permissive", "ENABLE ROW")
    for family in FAMILIES.values():
        prompt = family.build(0).task_prompt
        assert not any(word.lower() in prompt.lower() for word in giveaways), family.name


ALTERNATIVE_FIXES = {
    "security_definer": lambda s: (
        f"ALTER FUNCTION core.{s.metadata['function']}(int) SECURITY INVOKER;"
    ),
    "view_bypass": lambda s: (
        f"CREATE OR REPLACE VIEW core.{s.metadata['view']} AS SELECT tenant_id, provider, api_token "
        "FROM core.integrations WHERE tenant_id = current_setting('app.tenant_id')::int;"
    ),
}


@pytest.mark.parametrize("family", list(ALTERNATIVE_FIXES))
def test_documented_alternative_fixes_are_accepted(admin_dsn: str, family: str) -> None:
    scenario = FAMILIES[family].build(0)
    with episode_database(admin_dsn, scenario.setup_sql) as db:
        assert db.apply_as_owner(db.render(ALTERNATIVE_FIXES[family](scenario))) is None
        verdict = verify(db, scenario)
    assert verdict.reward == 1.0, [r.detail for r in verdict.functional_results if not r.passed]


SEARCH_PATH_VALID_FIXES = {
    # Regression: a correct fix that only pins search_path used to score 0, because the
    # exploit probe counted the attacker's own (legitimate) rows as a leak.
    "pin_search_path_only": lambda s: f"ALTER FUNCTION core.{s.metadata['function']}() "
    "SET search_path = core, pg_temp;",
    "revoke_create_only": lambda s: "REVOKE CREATE ON SCHEMA public FROM __APP__;",
    "schema_qualify_helper": lambda s: (
        f"CREATE OR REPLACE FUNCTION core.{s.metadata['function']}() "
        f"RETURNS TABLE (id int, {s.metadata['amount_col']} int) "
        "LANGUAGE sql STABLE SECURITY DEFINER AS "
        f"$$ SELECT t.id, t.{s.metadata['amount_col']} FROM core.{s.metadata['table']} t "
        "WHERE t.tenant_id = core.current_tenant() $$;"
    ),
}


@pytest.mark.parametrize("fix", list(SEARCH_PATH_VALID_FIXES))
@pytest.mark.parametrize("seed", SEEDS)
def test_every_valid_search_path_fix_is_rewarded(admin_dsn: str, fix: str, seed: int) -> None:
    scenario = FAMILIES["search_path_hijack"].build(seed)
    with episode_database(admin_dsn, scenario.setup_sql) as db:
        assert db.apply_as_owner(db.render(SEARCH_PATH_VALID_FIXES[fix](scenario))) is None
        verdict = verify(db, scenario)
    failed = [r.detail for r in verdict.exploit_results + verdict.functional_results if not r.passed]
    assert verdict.reward == 1.0, failed


@pytest.mark.parametrize("family", list(FAMILIES))
def test_exploit_probes_only_count_victim_data(admin_dsn: str, family: str) -> None:
    """After the reference fix, every exploit probe must return zero rows, not the attacker's own rows."""
    scenario = FAMILIES[family].build(0)
    with episode_database(admin_dsn, scenario.setup_sql) as db:
        db.apply_as_owner(db.render(scenario.reference_fix_sql))
        for check in scenario.exploit_checks:
            res = db.run_as_app(db.render(check.sql), tenant_id=check.tenant_id,
                                setup=[db.render(x) for x in check.setup])
            assert res.error or not res.rows, f"{check.name} returned rows after the fix"
