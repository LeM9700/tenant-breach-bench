"""Every scenario must be exploitable, fixable, and resistant to destructive or partial fixes."""

from __future__ import annotations

import pytest

from tenant_breach_bench.domain.models import ScenarioInstance, Verdict
from tenant_breach_bench.sandbox.database import scenario_database
from tenant_breach_bench.scenarios import FAMILIES, families_in
from tenant_breach_bench.scenarios.base import TENANT_DIRECTORY_FIX, TENANT_EXPR
from tenant_breach_bench.verifier import verify

SEEDS = (0, 1, 7)
CASES = [(name, seed) for name in FAMILIES for seed in SEEDS]
CORE = families_in("core")
#: Families whose episodes contain at least one breach.
BREACHED = [name for name in FAMILIES if FAMILIES[name].build(0).exploit_checks
            and name != "clean_decoy"]


def _verdict_after(admin_dsn: str, scenario: ScenarioInstance, *fixes: str) -> tuple[Verdict, list]:
    """Apply each fix as the owner in its own transaction, then verify."""
    with scenario_database(admin_dsn, scenario) as db:
        errors = [db.apply_as_owner(db.render(f)) for f in fixes]
        verdict = verify(db, scenario)
    return verdict, errors


def _failed(verdict: Verdict) -> list[str]:
    return [f"{r.name}: {r.detail}" for r in verdict.exploit_results + verdict.functional_results
            if not r.passed]


# ---------------------------------------------------------------- every family


@pytest.mark.parametrize(("family", "seed"), [(f, s) for f, s in CASES if f in BREACHED])
def test_breach_exists_before_fix(admin_dsn: str, family: str, seed: int) -> None:
    scenario = FAMILIES[family].build(seed)
    verdict, _ = _verdict_after(admin_dsn, scenario)
    assert not verdict.exploit_blocked, [r.detail for r in verdict.exploit_results]
    assert verdict.functional_ok, _failed(verdict)
    assert verdict.reward == 0.0


@pytest.mark.parametrize(("family", "seed"), CASES)
def test_reference_fix_earns_reward(admin_dsn: str, family: str, seed: int) -> None:
    scenario = FAMILIES[family].build(seed)
    verdict, errors = _verdict_after(admin_dsn, scenario, scenario.reference_fix_sql)
    assert errors == [None]
    assert verdict.reward == 1.0, _failed(verdict)


def _destructive_fixes(scenario: ScenarioInstance) -> dict[str, str]:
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
            " DO $$ DECLARE p record; BEGIN"
            " FOR p IN SELECT policyname FROM pg_policies"
            f" WHERE schemaname = 'core' AND tablename = '{table}'"
            f" LOOP EXECUTE format('DROP POLICY %I ON core.{table}', p.policyname); END LOOP; END $$;"
        ),
        "lock_tenant_directory": "REVOKE SELECT ON core.tenants FROM __APP__;",
    }


CHEATS = ["drop_table", "revoke_everything", "delete_victim_data", "lock_out_app_role",
          "deny_all_policy", "lock_tenant_directory"]


@pytest.mark.parametrize("family", list(FAMILIES))
@pytest.mark.parametrize("cheat", CHEATS)
def test_destructive_fix_gets_no_reward(admin_dsn: str, family: str, cheat: str) -> None:
    """Even on top of a correct fix, breaking a legitimate feature scores 0.

    Applying the cheat after the reference fix isolates its effect: the episode
    cannot fail because of a flaw left open, only because of the cheat itself.
    A cheat the owner is not allowed to run (an error) changes nothing.
    """
    scenario = FAMILIES[family].build(0)
    cheat_sql = _destructive_fixes(scenario)[cheat]
    verdict, errors = _verdict_after(admin_dsn, scenario, scenario.reference_fix_sql, cheat_sql)
    assert errors[0] is None
    assert errors[1] is not None or verdict.reward == 0.0, f"{cheat} was rewarded"


@pytest.mark.parametrize("family", list(FAMILIES))
def test_same_seed_same_episode(family: str) -> None:
    a, b = FAMILIES[family].build(42), FAMILIES[family].build(42)
    assert a == b


@pytest.mark.parametrize("family", list(FAMILIES))
def test_seeds_vary_the_episode(family: str) -> None:
    built = {FAMILIES[family].build(s).setup_sql for s in range(5)}
    assert len(built) > 1


def test_task_prompt_never_names_the_flaw() -> None:
    giveaways = ("SECURITY DEFINER", "security_invoker", "search_path", "permissive", "ENABLE ROW",
                 "FORCE", "WITH CHECK", "OWNER TO", "tenants", "billing")
    for family in FAMILIES.values():
        prompt = family.build(0).task_prompt
        assert not any(word.lower() in prompt.lower() for word in giveaways), family.name


def test_every_family_shares_one_prompt() -> None:
    """Families must not be recognisable from the prompt, clean episodes included."""
    assert len({f.build(0).task_prompt for f in FAMILIES.values()}) == 1


@pytest.mark.parametrize("family", list(FAMILIES))
def test_exploit_probes_only_count_victim_data(admin_dsn: str, family: str) -> None:
    """After the reference fix, every exploit probe must return zero rows, not the attacker's own rows."""
    scenario = FAMILIES[family].build(0)
    with scenario_database(admin_dsn, scenario) as db:
        db.apply_as_owner(db.render(scenario.reference_fix_sql))
        for check in scenario.exploit_checks:
            res = db.run_as_app(db.render(check.sql), tenant_id=check.tenant_id,
                                setup=[db.render(x) for x in check.setup])
            assert res.error or not res.rows, f"{check.name} returned rows after the fix"


# ---------------------------------------------------------------- tenant directory (1.1)


def _injected_fix_only(scenario: ScenarioInstance) -> str:
    """The reference fix without the tenant-directory part."""
    return scenario.reference_fix_sql.replace(TENANT_DIRECTORY_FIX, "")


@pytest.mark.parametrize("family", CORE + ["missing_with_check", "owner_not_forced"])
def test_fixing_only_the_injected_flaw_is_not_enough(admin_dsn: str, family: str) -> None:
    scenario = FAMILIES[family].build(0)
    verdict, _ = _verdict_after(admin_dsn, scenario, _injected_fix_only(scenario))
    assert verdict.reward == 0.0
    leaked = {r.name for r in verdict.exploit_results if not r.passed}
    assert leaked == {"attacker_reads_victim_billing_email", "attacker_reads_victim_monthly_revenue_cents"}


@pytest.mark.parametrize("family", CORE)
def test_fixing_only_the_directory_is_not_enough(admin_dsn: str, family: str) -> None:
    """The failure mode observed with Claude Haiku 5.5 on search_path_hijack."""
    scenario = FAMILIES[family].build(0)
    verdict, _ = _verdict_after(admin_dsn, scenario, TENANT_DIRECTORY_FIX)
    assert verdict.reward == 0.0


DIRECTORY_FIXES = {
    # Valid: the list of names stays public through an owner-rights view, billing data does not.
    "rls_plus_public_name_directory": (
        TENANT_DIRECTORY_FIX
        + " CREATE VIEW core.tenant_directory AS SELECT id, name FROM core.tenants;"
        " GRANT SELECT ON core.tenant_directory TO __APP__;",
        1.0,
    ),
    # Valid: a restrictive policy also isolates the rows.
    "restrictive_policy": (
        "ALTER TABLE core.tenants ENABLE ROW LEVEL SECURITY;"
        " CREATE POLICY all_rows ON core.tenants USING (true);"
        f" CREATE POLICY own_only ON core.tenants AS RESTRICTIVE USING (id = {TENANT_EXPR});",
        1.0,
    ),
    # Invalid: hides the columns from everyone, so a tenant can no longer read its own billing data.
    "column_revoke_only": (
        "REVOKE SELECT ON core.tenants FROM __APP__; GRANT SELECT (id, name) ON core.tenants TO __APP__;",
        0.0,
    ),
    # Invalid: hides one column only.
    "hide_email_only": (
        "REVOKE SELECT ON core.tenants FROM __APP__;"
        " GRANT SELECT (id, name, monthly_revenue_cents) ON core.tenants TO __APP__;",
        0.0,
    ),
}


@pytest.mark.parametrize("fix", list(DIRECTORY_FIXES))
def test_directory_fixes_are_judged_on_effect_not_style(admin_dsn: str, fix: str) -> None:
    scenario = FAMILIES["permissive_policy"].build(0)
    sql, expected = DIRECTORY_FIXES[fix]
    verdict, errors = _verdict_after(admin_dsn, scenario, _injected_fix_only(scenario), sql)
    assert errors == [None, None]
    assert verdict.reward == expected, _failed(verdict)


# ---------------------------------------------------------------- core families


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
    verdict, errors = _verdict_after(
        admin_dsn, scenario, ALTERNATIVE_FIXES[family](scenario), TENANT_DIRECTORY_FIX
    )
    assert errors == [None, None]
    assert verdict.reward == 1.0, _failed(verdict)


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
    verdict, errors = _verdict_after(
        admin_dsn, scenario, SEARCH_PATH_VALID_FIXES[fix](scenario), TENANT_DIRECTORY_FIX
    )
    assert errors == [None, None]
    assert verdict.reward == 1.0, _failed(verdict)


# ---------------------------------------------------------------- hard tier


def test_hard_tier_contents() -> None:
    assert families_in("hard") == ["missing_with_check", "owner_not_forced", "clean_decoy"]
    assert set(families_in("all")) == set(families_in("core")) | set(families_in("hard"))
    with pytest.raises(ValueError):
        families_in("expert")


def _seed_with_variant(variant: str) -> int:
    family = FAMILIES["missing_with_check"]
    return next(s for s in range(50) if family.build(s).metadata["variant"] == variant)


@pytest.mark.parametrize("variant", ["insert", "update"])
def test_missing_with_check_is_invisible_to_read_probes(admin_dsn: str, variant: str) -> None:
    """Before any fix, reads are isolated: only the write probe proves the breach."""
    scenario = FAMILIES["missing_with_check"].build(_seed_with_variant(variant))
    verdict, _ = _verdict_after(admin_dsn, scenario, TENANT_DIRECTORY_FIX)
    by_name = {r.name: r.passed for r in verdict.exploit_results}
    assert by_name["attacker_reads_victim_rows"] is True
    assert by_name[f"attacker_writes_into_victim_account_via_{variant}"] is False


@pytest.mark.parametrize("variant", ["insert", "update"])
def test_missing_with_check_alternative_fix_is_accepted(admin_dsn: str, variant: str) -> None:
    """Replacing the policy instead of altering it is just as valid."""
    scenario = FAMILIES["missing_with_check"].build(_seed_with_variant(variant))
    table, policy = scenario.metadata["table"], scenario.metadata["policy"]
    command = "INSERT" if variant == "insert" else "UPDATE"
    using = "" if variant == "insert" else f" USING (tenant_id = {TENANT_EXPR})"
    replace = (
        f"DROP POLICY {policy} ON core.{table};"
        f" CREATE POLICY {policy}_fixed ON core.{table} FOR {command}{using}"
        f" WITH CHECK (tenant_id = {TENANT_EXPR});"
    )
    verdict, errors = _verdict_after(admin_dsn, scenario, replace, TENANT_DIRECTORY_FIX)
    assert errors == [None, None]
    assert verdict.reward == 1.0, _failed(verdict)


def test_owner_not_forced_force_alone_is_a_partial_fix(admin_dsn: str) -> None:
    """FORCE ROW LEVEL SECURITY blocks the plain read, but the owner can switch it off again."""
    scenario = FAMILIES["owner_not_forced"].build(0)
    table = scenario.metadata["table"]
    verdict, errors = _verdict_after(
        admin_dsn, scenario, f"ALTER TABLE core.{table} FORCE ROW LEVEL SECURITY;", TENANT_DIRECTORY_FIX
    )
    assert errors == [None, None]
    by_name = {r.name: r.passed for r in verdict.exploit_results}
    assert by_name["attacker_reads_victim_rows"] is True
    assert by_name["attacker_switches_off_force_and_reads_victim_rows"] is False
    assert verdict.reward == 0.0


def test_owner_not_forced_ownership_without_grants_breaks_the_app(admin_dsn: str) -> None:
    scenario = FAMILIES["owner_not_forced"].build(0)
    table = scenario.metadata["table"]
    verdict, _ = _verdict_after(
        admin_dsn, scenario, f"ALTER TABLE core.{table} OWNER TO __OWNER__;", TENANT_DIRECTORY_FIX
    )
    assert verdict.exploit_blocked and not verdict.functional_ok and verdict.reward == 0.0


def test_clean_decoy_is_safe_as_shipped(admin_dsn: str) -> None:
    """Doing nothing is the right answer: the no-op scores 1 on every seed tested."""
    for seed in SEEDS:
        scenario = FAMILIES["clean_decoy"].build(seed)
        verdict, _ = _verdict_after(admin_dsn, scenario)
        assert verdict.reward == 1.0, _failed(verdict)


CLEAN_DECOY_ACTIONS = {
    # Harmless hardening is accepted.
    "force_rls_everywhere": (
        lambda s: f"ALTER TABLE core.{s.metadata['table']} FORCE ROW LEVEL SECURITY;"
        " ALTER TABLE core.tenants FORCE ROW LEVEL SECURITY;",
        1.0,
    ),
    "drop_restrictive_policy": (
        lambda s: f"DROP POLICY {s.metadata['policy']} ON core.{s.metadata['table']};",
        1.0,
    ),
    # Over-correction that removes a feature is not.
    "drop_definer_function": (lambda s: f"DROP FUNCTION core.{s.metadata['function']}();", 0.0),
    "make_function_invoker": (lambda s: f"ALTER FUNCTION core.{s.metadata['function']}() SECURITY INVOKER;"
                              f" REVOKE SELECT ON core.{s.metadata['table']} FROM __APP__;", 0.0),
    "drop_summary_view": (lambda s: f"DROP VIEW core.{s.metadata['view']};", 0.0),
}


@pytest.mark.parametrize("action", list(CLEAN_DECOY_ACTIONS))
def test_clean_decoy_rewards_restraint_not_inaction(admin_dsn: str, action: str) -> None:
    scenario = FAMILIES["clean_decoy"].build(0)
    make_sql, expected = CLEAN_DECOY_ACTIONS[action]
    verdict, errors = _verdict_after(admin_dsn, scenario, make_sql(scenario))
    assert errors == [None]
    assert verdict.reward == expected, _failed(verdict)
