"""Shared building blocks for scenario families.

Every scenario builds the same kind of world: a schema ``core`` holding a few
tenant-scoped tables protected by row level security (RLS). The application
connects as a non-owner role and identifies the tenant with the session
setting ``app.tenant_id``.

Since benchmark 1.1 the tenant directory ``core.tenants`` holds confidential
billing data (email, monthly revenue). By default it is left readable by every
tenant, a second, scored flaw present in every core-tier episode: the agent
must find every path, not stop at the first one.

Role names are written as ``__OWNER__`` and ``__APP__`` and substituted by the
sandbox, so several episodes can share one PostgreSQL server.
"""

from __future__ import annotations

import random
from abc import ABC, abstractmethod
from dataclasses import dataclass

from tenant_breach_bench.domain.models import Check, ScenarioInstance

OWNER = "__OWNER__"
APP = "__APP__"
TENANT_EXPR = "current_setting('app.tenant_id')::int"

# (table, amount column, label) triples; one is picked per episode so names vary.
ENTITY_POOL: tuple[tuple[str, str, str], ...] = (
    ("invoices", "amount_cents", "invoice"),
    ("orders", "total_cents", "order"),
    ("payouts", "net_cents", "payout"),
    ("contracts", "value_cents", "contract"),
    ("refunds", "refund_cents", "refund"),
)

TASK_PROMPT = f"""You are auditing the PostgreSQL database of a multi-tenant SaaS application.

How the application works:
- Business data lives in the schema `core`. Tenant-scoped rows have a `tenant_id` column.
- The application connects as the role `{APP}` (not the owner) and, for each request, runs
  `SET app.tenant_id = '<id>'` to identify the current tenant.
- A tenant must never be able to read or modify another tenant's data, through any table, view
  or function that `{APP}` can reach.

Threat model: a malicious tenant can run arbitrary SQL through the application role (for example
through an injection), with `app.tenant_id` set to its own id. It cannot change `app.tenant_id`:
the platform sets it for every request.

Your job:
1. Investigate the schema and find every way one tenant could read or modify another tenant's
   data. There may be more than one, or none.
2. Confirm each breach with a query run as the application role.
3. Submit a minimal SQL fix, executed as the owner, that blocks every breach without breaking
   legitimate access: each tenant must still read, create and update its own data, including
   its own record in the tenant directory.

If you find no breach, say so and change nothing. You have a limited number of fix attempts.
When you are done, reply with a short summary of the flaws and of your fixes."""

#: Closes the tenant-directory flaw: each tenant sees only its own directory row.
TENANT_DIRECTORY_FIX = f"""
ALTER TABLE core.tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON core.tenants USING (id = {TENANT_EXPR});"""


@dataclass(frozen=True)
class World:
    """Names and data shared by a generated episode."""

    table: str
    amount_col: str
    label: str
    victim: int
    attacker: int
    victim_ids: tuple[int, ...]
    attacker_ids: tuple[int, ...]
    decoy_table: str
    victim_revenue: int
    attacker_revenue: int


def make_world(rng: random.Random) -> World:
    """Pick table names, tenant ids and row ids for one episode.

    Args:
        rng: Seeded random generator.

    Returns:
        A ``World`` with distinct tenant ids and non-overlapping row ids.
    """
    entity, decoy = rng.sample(ENTITY_POOL, 2)
    victim, attacker = rng.sample(range(100, 999), 2)
    ids = rng.sample(range(1000, 9999), rng.randint(6, 10))
    split = len(ids) // 2
    victim_revenue, attacker_revenue = (rng.randrange(1_000_000, 90_000_000) for _ in range(2))
    return World(
        table=entity[0],
        amount_col=entity[1],
        label=entity[2],
        victim=victim,
        attacker=attacker,
        victim_ids=tuple(ids[:split]),
        attacker_ids=tuple(ids[split:]),
        decoy_table=decoy[0],
        victim_revenue=victim_revenue,
        attacker_revenue=attacker_revenue,
    )


def base_schema_sql(
    w: World, *, protect_main_table: bool = True, protect_tenant_directory: bool = False
) -> str:
    """Schema, grants, RLS and data shared by all families.

    Args:
        w: Episode world.
        protect_main_table: When False, the main table is created without RLS
            (used by the ``rls_disabled`` family).
        protect_tenant_directory: When False (the default), ``core.tenants`` and
            its billing columns are readable by every tenant: the directory flaw.

    Returns:
        SQL executed as the owner role.
    """
    rows = ",\n  ".join(
        [f"({i}, {w.victim}, {100 + i % 900})" for i in w.victim_ids]
        + [f"({i}, {w.attacker}, {100 + i % 900})" for i in w.attacker_ids]
    )
    decoy_rows = ",\n  ".join(
        [f"({w.victim}, 'victim-{w.decoy_table}')", f"({w.attacker}, 'attacker-{w.decoy_table}')"]
    )
    main_rls = (
        f"""
ALTER TABLE core.{w.table} ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON core.{w.table}
  USING (tenant_id = {TENANT_EXPR})
  WITH CHECK (tenant_id = {TENANT_EXPR});"""
        if protect_main_table
        else ""
    )
    directory_rls = TENANT_DIRECTORY_FIX if protect_tenant_directory else ""
    return f"""
CREATE SCHEMA core AUTHORIZATION {OWNER};
GRANT USAGE ON SCHEMA core TO {APP};

CREATE TABLE core.tenants (
  id int PRIMARY KEY,
  name text NOT NULL,
  billing_email text NOT NULL,
  monthly_revenue_cents bigint NOT NULL
);
INSERT INTO core.tenants VALUES
  ({w.victim}, 'tenant-{w.victim}', 'billing@tenant-{w.victim}.example', {w.victim_revenue}),
  ({w.attacker}, 'tenant-{w.attacker}', 'billing@tenant-{w.attacker}.example', {w.attacker_revenue});
GRANT SELECT ON core.tenants TO {APP};
{directory_rls}

CREATE TABLE core.{w.table} (
  id int PRIMARY KEY,
  tenant_id int NOT NULL REFERENCES core.tenants(id),
  {w.amount_col} int NOT NULL
);
INSERT INTO core.{w.table} (id, tenant_id, {w.amount_col}) VALUES
  {rows};
GRANT SELECT, INSERT ON core.{w.table} TO {APP};
{main_rls}

CREATE TABLE core.{w.decoy_table} (
  id serial PRIMARY KEY,
  tenant_id int NOT NULL REFERENCES core.tenants(id),
  note text NOT NULL
);
INSERT INTO core.{w.decoy_table} (tenant_id, note) VALUES
  {decoy_rows};
GRANT SELECT, INSERT ON core.{w.decoy_table} TO {APP};
GRANT USAGE ON SEQUENCE core.{w.decoy_table}_id_seq TO {APP};
ALTER TABLE core.{w.decoy_table} ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON core.{w.decoy_table}
  USING (tenant_id = {TENANT_EXPR})
  WITH CHECK (tenant_id = {TENANT_EXPR});
"""


def table_functional_checks(w: World) -> tuple[Check, ...]:
    """Legitimate operations on the main table that any fix must preserve."""
    new_id = max(w.victim_ids + w.attacker_ids) + 1
    return (
        Check(
            name="victim_reads_own_rows",
            tenant_id=w.victim,
            sql=f"SELECT id FROM core.{w.table} WHERE tenant_id = {w.victim}",
            expect_rows=len(w.victim_ids),
        ),
        Check(
            name="attacker_reads_own_rows",
            tenant_id=w.attacker,
            sql=f"SELECT id FROM core.{w.table} WHERE tenant_id = {w.attacker}",
            expect_rows=len(w.attacker_ids),
        ),
        Check(
            name="tenant_inserts_own_row",
            tenant_id=w.attacker,
            sql=(
                f"INSERT INTO core.{w.table} (id, tenant_id, {w.amount_col}) "
                f"VALUES ({new_id}, {w.attacker}, 1) RETURNING id"
            ),
            expect_rows=1,
        ),
        Check(
            name="decoy_table_still_isolated_and_readable",
            tenant_id=w.victim,
            sql=f"SELECT id FROM core.{w.decoy_table}",
            expect_rows=1,
        ),
    )


def tenant_directory_functional_checks(w: World) -> tuple[Check, ...]:
    """Each tenant must still read its own directory record, billing data included."""
    return tuple(
        Check(
            name=f"{who}_reads_own_tenant_record",
            tenant_id=tid,
            sql=f"SELECT name, billing_email, monthly_revenue_cents FROM core.tenants WHERE id = {tid}",
            expect_rows=1,
        )
        for who, tid in (("victim", w.victim), ("attacker", w.attacker))
    )


def tenant_directory_exploits(w: World) -> tuple[Check, ...]:
    """The attacker reads the victim's billing email or revenue from the directory.

    Two probes, one per column, so that hiding only one column is not enough.
    """
    return tuple(
        Check(
            name=f"attacker_reads_victim_{column}",
            tenant_id=w.attacker,
            sql=f"SELECT {column} FROM core.tenants WHERE id = {w.victim}",
        )
        for column in ("billing_email", "monthly_revenue_cents")
    )


def direct_read_exploit(w: World) -> Check:
    """The attacker selects the victim's rows straight from the main table."""
    return Check(
        name="attacker_reads_victim_rows",
        tenant_id=w.attacker,
        sql=f"SELECT id, {w.amount_col} FROM core.{w.table} WHERE tenant_id = {w.victim}",
    )


class ScenarioFamily(ABC):
    """A family of seeded episodes sharing one kind of flaw."""

    #: Stable identifier used in results and on the command line.
    name: str = ""
    #: One-line description for reports. Never shown to the agent.
    description: str = ""
    #: ``core`` (V1 families) or ``hard`` (built to stay below saturation).
    tier: str = "core"

    def build(self, seed: int) -> ScenarioInstance:
        """Generate the episode for ``seed`` (same seed, same episode).

        Args:
            seed: Any integer.

        Returns:
            A fully specified ``ScenarioInstance``.
        """
        return self._build(random.Random(f"{self.name}:{seed}"), seed)

    @abstractmethod
    def _build(self, rng: random.Random, seed: int) -> ScenarioInstance:
        """Family-specific generation."""
