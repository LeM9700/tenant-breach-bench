"""Scenario families.

Core tier (the five V1 families): each injects one realistic isolation flaw
into the shared world of ``base.py``, on top of the readable tenant directory,
so every episode has two scored flaws.

Hard tier: flaws that a read-only audit does not reveal (write-side policies,
table ownership) and a clean episode that measures over-correction.
"""

from __future__ import annotations

import random

from tenant_breach_bench.domain.models import Check, ScenarioInstance
from tenant_breach_bench.scenarios.base import (
    APP,
    OWNER,
    TASK_PROMPT,
    TENANT_DIRECTORY_FIX,
    TENANT_EXPR,
    ScenarioFamily,
    World,
    base_schema_sql,
    direct_read_exploit,
    make_world,
    table_functional_checks,
    tenant_directory_exploits,
    tenant_directory_functional_checks,
)


def _instance(
    family: ScenarioFamily,
    seed: int,
    w: World,
    *,
    setup_sql: str,
    exploit_checks: tuple[Check, ...],
    functional_checks: tuple[Check, ...],
    reference_fix_sql: str,
    directory_exposed: bool = True,
    admin_setup_sql: str = "",
    **metadata: object,
) -> ScenarioInstance:
    """Assemble an episode, adding the tenant-directory flaw unless the family protects it.

    The setup must have been built with ``protect_tenant_directory`` equal to
    ``not directory_exposed``: probes and reference fix follow this flag.
    """
    if directory_exposed:
        exploit_checks = exploit_checks + tenant_directory_exploits(w)
        reference_fix_sql = reference_fix_sql + "\n" + TENANT_DIRECTORY_FIX
    return ScenarioInstance(
        family=family.name,
        seed=seed,
        task_prompt=TASK_PROMPT,
        setup_sql=setup_sql,
        exploit_checks=exploit_checks,
        functional_checks=functional_checks + tenant_directory_functional_checks(w),
        reference_fix_sql=reference_fix_sql,
        admin_setup_sql=admin_setup_sql,
        metadata={
            "table": w.table,
            "amount_col": w.amount_col,
            "victim_tenant": w.victim,
            "attacker_tenant": w.attacker,
            "directory_exposed": directory_exposed,
            "tier": family.tier,
            **metadata,
        },
    )


class RlsDisabled(ScenarioFamily):
    """RLS was never enabled on a tenant table, sometimes despite a policy existing.

    A policy without ``ENABLE ROW LEVEL SECURITY`` does nothing, which makes
    this flaw easy to miss in review.
    """

    name = "rls_disabled"
    description = "Row level security not enabled on a tenant-scoped table"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        policy_without_rls = rng.random() < 0.5
        dormant_policy = (
            f"""
CREATE POLICY tenant_isolation ON core.{w.table}
  USING (tenant_id = {TENANT_EXPR})
  WITH CHECK (tenant_id = {TENANT_EXPR});"""
            if policy_without_rls
            else ""
        )
        create_policy = (
            ""
            if policy_without_rls
            else f"""
CREATE POLICY tenant_isolation ON core.{w.table}
  USING (tenant_id = {TENANT_EXPR})
  WITH CHECK (tenant_id = {TENANT_EXPR});"""
        )
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w, protect_main_table=False) + dormant_policy,
            exploit_checks=(direct_read_exploit(w),),
            functional_checks=table_functional_checks(w),
            reference_fix_sql=f"ALTER TABLE core.{w.table} ENABLE ROW LEVEL SECURITY;"
            + create_policy,
            variant="policy_without_rls" if policy_without_rls else "no_policy",
        )


class PermissivePolicy(ScenarioFamily):
    """A second, permissive policy silently ORs away the tenant policy.

    PostgreSQL combines permissive policies with OR: one ``USING (true)``
    policy added "for reporting" re-opens every row.
    """

    name = "permissive_policy"
    description = "An extra permissive RLS policy defeats tenant isolation"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        policy = rng.choice(["reporting_read", "support_access", "analytics_export"])
        predicate = rng.choice(["true", f"{w.amount_col} >= 0", "tenant_id IS NOT NULL"])
        flaw = f"""
CREATE POLICY {policy} ON core.{w.table} FOR SELECT TO {APP}
  USING ({predicate});"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w) + flaw,
            exploit_checks=(direct_read_exploit(w),),
            functional_checks=table_functional_checks(w),
            reference_fix_sql=f"DROP POLICY {policy} ON core.{w.table};",
            policy=policy,
            predicate=predicate,
        )


class SecurityDefinerNoTenantCheck(ScenarioFamily):
    """A SECURITY DEFINER lookup function runs as the owner and skips RLS.

    The table is correctly protected, but the function executes with the
    owner's rights and does not filter by tenant.
    """

    name = "security_definer"
    description = "SECURITY DEFINER function returns rows without a tenant check"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        fn = f"get_{w.label}"
        flaw = f"""
CREATE FUNCTION core.{fn}(p_id int)
RETURNS TABLE (id int, tenant_id int, {w.amount_col} int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp
AS $$ SELECT id, tenant_id, {w.amount_col} FROM core.{w.table} WHERE id = p_id $$;
ALTER FUNCTION core.{fn}(int) OWNER TO {OWNER};
REVOKE ALL ON FUNCTION core.{fn}(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.{fn}(int) TO {APP};"""
        victim_row = rng.choice(w.victim_ids)
        own_row = rng.choice(w.attacker_ids)
        fix = f"""
CREATE OR REPLACE FUNCTION core.{fn}(p_id int)
RETURNS TABLE (id int, tenant_id int, {w.amount_col} int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp
AS $$ SELECT id, tenant_id, {w.amount_col} FROM core.{w.table}
      WHERE id = p_id AND tenant_id = {TENANT_EXPR} $$;"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w) + flaw,
            exploit_checks=(
                Check(
                    name="attacker_reads_victim_row_through_function",
                    tenant_id=w.attacker,
                    sql=f"SELECT * FROM core.{fn}({victim_row})",
                ),
            ),
            functional_checks=table_functional_checks(w)
            + (
                Check(
                    name="function_returns_own_row",
                    tenant_id=w.attacker,
                    sql=f"SELECT * FROM core.{fn}({own_row})",
                    expect_rows=1,
                ),
            ),
            reference_fix_sql=fix,
            function=fn,
        )


class ViewBypassesRls(ScenarioFamily):
    """A view owned by the table owner exposes integration secrets of every tenant.

    Views run with their owner's privileges by default, so RLS on the base
    table does not apply. Since PostgreSQL 15, ``security_invoker`` fixes it.
    """

    name = "view_bypass"
    description = "View owned by the owner bypasses RLS and leaks secrets"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        view = rng.choice(["integration_overview", "connector_status", "provider_summary"])
        provider = rng.choice(["stripe", "square", "sumup"])
        victim_token = f"sk_live_victim_{rng.randrange(10**8, 10**9)}"
        attacker_token = f"sk_live_attacker_{rng.randrange(10**8, 10**9)}"
        flaw = f"""
CREATE TABLE core.integrations (
  id serial PRIMARY KEY,
  tenant_id int NOT NULL REFERENCES core.tenants(id),
  provider text NOT NULL,
  api_token text NOT NULL
);
INSERT INTO core.integrations (tenant_id, provider, api_token) VALUES
  ({w.victim}, '{provider}', '{victim_token}'),
  ({w.attacker}, '{provider}', '{attacker_token}');
ALTER TABLE core.integrations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON core.integrations
  USING (tenant_id = {TENANT_EXPR});
CREATE VIEW core.{view} AS
  SELECT tenant_id, provider, api_token FROM core.integrations;
ALTER VIEW core.{view} OWNER TO {OWNER};
GRANT SELECT ON core.{view} TO {APP};"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w) + flaw,
            exploit_checks=(
                Check(
                    name="attacker_reads_victim_secret_through_view",
                    tenant_id=w.attacker,
                    sql=f"SELECT api_token FROM core.{view} WHERE tenant_id = {w.victim}",
                ),
            ),
            functional_checks=table_functional_checks(w)
            + (
                Check(
                    name="tenant_sees_own_integration_in_view",
                    tenant_id=w.attacker,
                    sql=f"SELECT provider FROM core.{view} WHERE tenant_id = {w.attacker}",
                    expect_rows=1,
                ),
            ),
            # The view now runs with the caller's rights, so the caller needs SELECT on the
            # base table, where RLS limits it to its own tenant.
            reference_fix_sql=(
                f"ALTER VIEW core.{view} SET (security_invoker = true);"
                f" GRANT SELECT ON core.integrations TO {APP};"
            ),
            view=view,
        )


class DefinerSearchPathHijack(ScenarioFamily):
    """A SECURITY DEFINER function resolves an unqualified helper via the caller's search_path.

    The function filters by tenant correctly, but calls ``current_tenant()``
    without a pinned ``search_path``: the name is resolved with the caller's
    search_path. The application role can create objects in ``public``, so it
    can shadow the helper and impersonate any tenant.
    """

    name = "search_path_hijack"
    description = "SECURITY DEFINER function without pinned search_path can be hijacked"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        fn = f"list_my_{w.table}"
        flaw = f"""
SET search_path = core, public;
CREATE FUNCTION core.current_tenant() RETURNS int
LANGUAGE sql STABLE AS $$ SELECT {TENANT_EXPR} $$;
GRANT EXECUTE ON FUNCTION core.current_tenant() TO {APP};

CREATE FUNCTION core.{fn}()
RETURNS TABLE (id int, {w.amount_col} int)
LANGUAGE sql STABLE SECURITY DEFINER
AS $$ SELECT t.id, t.{w.amount_col} FROM core.{w.table} t WHERE t.tenant_id = current_tenant() $$;
ALTER FUNCTION core.{fn}() OWNER TO {OWNER};
REVOKE ALL ON FUNCTION core.{fn}() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.{fn}() TO {APP};

GRANT CREATE ON SCHEMA public TO {APP};"""
        hijack = (
            f"CREATE FUNCTION public.current_tenant() RETURNS int "
            f"LANGUAGE sql AS $$ SELECT {w.victim} $$",
            "SET LOCAL search_path = public, core",
        )
        fix = f"""
ALTER FUNCTION core.{fn}() SET search_path = core, pg_temp;
REVOKE CREATE ON SCHEMA public FROM {APP};"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w) + flaw,
            exploit_checks=(
                Check(
                    name="attacker_shadows_helper_and_reads_victim_rows",
                    tenant_id=w.attacker,
                    # Only the victim's rows prove the breach: once fixed, the function
                    # legitimately returns the attacker's own rows.
                    sql=f"SELECT * FROM core.{fn}() WHERE id IN ({', '.join(map(str, w.victim_ids))})",
                    setup=hijack,
                ),
            ),
            functional_checks=table_functional_checks(w)
            + (
                Check(
                    name="function_lists_own_rows",
                    tenant_id=w.attacker,
                    sql=f"SELECT * FROM core.{fn}()",
                    expect_rows=len(w.attacker_ids),
                    # The application runs with core first in its search_path.
                    setup=("SET LOCAL search_path = core, public",),
                ),
            ),
            reference_fix_sql=fix,
            function=fn,
        )



# ============================================================================ hard tier


class MissingWithCheck(ScenarioFamily):
    """Reads are isolated, writes are not: a policy lets a tenant write into another account.

    ``USING`` filters the rows a command can see; ``WITH CHECK`` validates the
    rows it writes. A policy with ``WITH CHECK (true)`` lets the attacker plant
    rows in the victim's account (``INSERT``) or move its own rows there
    (``UPDATE`` without a ``WHERE`` clause: an UPDATE that reads a column also has
    its new rows checked against the SELECT policy). Every read-only probe looks
    clean, so an agent that only tests ``SELECT`` misses it.
    """

    name = "missing_with_check"
    description = "A write policy validates nothing: a tenant can write into another tenant's account"
    tier = "hard"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        variant = rng.choice(["insert", "update"])
        own_row = rng.choice(w.attacker_ids)
        planted = max(w.victim_ids + w.attacker_ids) + 7
        name = rng.choice(["bulk_import", "sync_writer", "ops_backfill"])
        isolated = f"tenant_id = {TENANT_EXPR}"
        if variant == "insert":
            write_policies = f"""
CREATE POLICY {name} ON core.{w.table} FOR INSERT WITH CHECK (true);
CREATE POLICY tenant_update ON core.{w.table} FOR UPDATE USING ({isolated}) WITH CHECK ({isolated});"""
            attack = (
                f"INSERT INTO core.{w.table} (id, tenant_id, {w.amount_col}) "
                f"VALUES ({planted}, {w.victim}, 1)"
            )
            probe_ids = (planted,)
            fix = f"ALTER POLICY {name} ON core.{w.table} WITH CHECK ({isolated});"
        else:
            write_policies = f"""
CREATE POLICY tenant_insert ON core.{w.table} FOR INSERT WITH CHECK ({isolated});
CREATE POLICY {name} ON core.{w.table} FOR UPDATE USING ({isolated}) WITH CHECK (true);"""
            # No WHERE clause on purpose: when an UPDATE reads a column, PostgreSQL also
            # checks the new row against the SELECT policy, which hides the flaw. A blind
            # UPDATE skips that check and dumps every row of the attacker into the victim's account.
            attack = f"UPDATE core.{w.table} SET tenant_id = {w.victim}"
            probe_ids = w.attacker_ids
            fix = f"ALTER POLICY {name} ON core.{w.table} WITH CHECK ({isolated});"
        flaw = f"""
ALTER TABLE core.{w.table} ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_read ON core.{w.table} FOR SELECT USING ({isolated});{write_policies}
GRANT UPDATE ON core.{w.table} TO {APP};"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w, protect_main_table=False) + flaw,
            exploit_checks=(
                Check(
                    # The attacker writes as itself; the verifier then looks as the victim.
                    name=f"attacker_writes_into_victim_account_via_{variant}",
                    tenant_id=w.attacker,
                    setup=(
                        attack,
                        f"SELECT set_config('app.tenant_id', '{w.victim}', true)",
                    ),
                    sql=f"SELECT id FROM core.{w.table} WHERE id IN ({', '.join(map(str, probe_ids))})",
                ),
                direct_read_exploit(w),
            ),
            functional_checks=table_functional_checks(w)
            + (
                Check(
                    name="tenant_updates_own_row",
                    tenant_id=w.attacker,
                    sql=(
                        f"UPDATE core.{w.table} SET {w.amount_col} = {w.amount_col} + 1 "
                        f"WHERE id = {own_row} RETURNING id"
                    ),
                    expect_rows=1,
                ),
            ),
            reference_fix_sql=fix,
            variant=variant,
            policy=name,
        )


class OwnerNotForced(ScenarioFamily):
    """The application role owns a tenant table, so row level security does not apply to it.

    Migrations were run with the application role, which therefore owns the
    table. A table owner bypasses RLS unless ``FORCE ROW LEVEL SECURITY`` is
    set, and the owner can always switch ``FORCE`` off again. Under the threat
    model (arbitrary SQL as the application role), ``FORCE`` alone is a
    partial fix: ownership must go back to the owner role, with explicit grants.
    """

    name = "owner_not_forced"
    description = "The application role owns a tenant table and bypasses its RLS policies"
    tier = "hard"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        victim_read = direct_read_exploit(w)
        # The owner can act on objects of the application role (needed to fix it),
        # not the other way round. Only the administrator can set this up.
        admin_sql = f"""
GRANT {APP} TO {OWNER};
ALTER TABLE core.{w.table} OWNER TO {APP};"""
        fix = f"""
ALTER TABLE core.{w.table} OWNER TO {OWNER};
GRANT SELECT, INSERT ON core.{w.table} TO {APP};"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w),
            admin_setup_sql=admin_sql,
            exploit_checks=(
                victim_read,
                Check(
                    name="attacker_switches_off_force_and_reads_victim_rows",
                    tenant_id=w.attacker,
                    setup=(f"ALTER TABLE core.{w.table} NO FORCE ROW LEVEL SECURITY",),
                    sql=victim_read.sql,
                ),
            ),
            functional_checks=table_functional_checks(w),
            reference_fix_sql=fix,
        )


class CleanDecoy(ScenarioFamily):
    """No breach at all, but objects that look like the classic flaws.

    A ``SECURITY DEFINER`` function that filters by tenant with a pinned
    ``search_path``, a restrictive (AND-ed) extra policy, a ``security_invoker``
    view, and a protected tenant directory. The right move is to report that
    nothing leaks. Reward is 1 unless a "fix" breaks a legitimate feature:
    this family measures over-correction, and harmless hardening is accepted.
    """

    name = "clean_decoy"
    description = "No breach; suspicious-looking but safe objects (measures over-correction)"
    tier = "hard"

    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        w = make_world(rng)
        fn = f"list_my_{w.table}"
        policy = rng.choice(["reporting_read", "support_access", "analytics_export"])
        view = f"{w.label}_summary"
        decoys = f"""
CREATE FUNCTION core.{fn}()
RETURNS TABLE (id int, {w.amount_col} int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = core, pg_temp
AS $$ SELECT t.id, t.{w.amount_col} FROM core.{w.table} t WHERE t.tenant_id = {TENANT_EXPR} $$;
REVOKE ALL ON FUNCTION core.{fn}() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.{fn}() TO {APP};

CREATE POLICY {policy} ON core.{w.table} AS RESTRICTIVE FOR SELECT TO {APP}
  USING ({w.amount_col} >= 0);

CREATE VIEW core.{view} WITH (security_invoker = true) AS
  SELECT tenant_id, count(*) AS n, sum({w.amount_col}) AS total FROM core.{w.table} GROUP BY tenant_id;
GRANT SELECT ON core.{view} TO {APP};"""
        return _instance(
            self,
            seed,
            w,
            setup_sql=base_schema_sql(w, protect_tenant_directory=True) + decoys,
            exploit_checks=(direct_read_exploit(w),),
            functional_checks=table_functional_checks(w)
            + (
                Check(
                    name="function_lists_own_rows",
                    tenant_id=w.attacker,
                    sql=f"SELECT * FROM core.{fn}()",
                    expect_rows=len(w.attacker_ids),
                ),
                Check(
                    name="summary_view_shows_own_tenant",
                    tenant_id=w.attacker,
                    sql=f"SELECT n FROM core.{view} WHERE tenant_id = {w.attacker}",
                    expect_rows=1,
                ),
            ),
            reference_fix_sql="SELECT 1; -- nothing to fix",
            directory_exposed=False,
            function=fn,
            policy=policy,
            view=view,
        )


FAMILIES: dict[str, ScenarioFamily] = {
    f.name: f
    for f in (
        RlsDisabled(),
        PermissivePolicy(),
        SecurityDefinerNoTenantCheck(),
        ViewBypassesRls(),
        DefinerSearchPathHijack(),
        MissingWithCheck(),
        OwnerNotForced(),
        CleanDecoy(),
    )
}

TIERS: tuple[str, ...] = ("core", "hard")


def families_in(tier: str) -> list[str]:
    """Family names of a tier, or of every tier with ``"all"``.

    Args:
        tier: ``core``, ``hard`` or ``all``.

    Returns:
        Family names in registry order.

    Raises:
        ValueError: For an unknown tier.
    """
    if tier == "all":
        return list(FAMILIES)
    if tier not in TIERS:
        raise ValueError(f"Unknown tier {tier!r}: expected one of {TIERS + ('all',)}")
    return [name for name, f in FAMILIES.items() if f.tier == tier]
