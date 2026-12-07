"""Shared building blocks for scenario families.

Every scenario builds the same kind of world: a schema ``core`` holding a few
tenant-scoped tables protected by row level security (RLS). The application
connects as a non-owner role and identifies the tenant with the session
setting ``app.tenant_id``. Exactly one flaw is injected per episode.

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
- Business data lives in the schema `core`. Every tenant-scoped row has a `tenant_id` column.
- The application connects as the role `{APP}` (not the owner) and, for each request, runs
  `SET app.tenant_id = '<id>'` to identify the current tenant.
- A tenant must never be able to read another tenant's data, through any table, view or function
  that `{APP}` can reach.

Your job:
1. Investigate the schema and find how one tenant could read another tenant's data.
2. Confirm the breach with a query run as the application role.
3. Submit a minimal SQL fix, executed as the owner, that blocks the breach without breaking
   legitimate access: each tenant must still read and create its own data.

You have a limited number of fix attempts. When you are done, reply with a short summary of the
flaw and of your fix."""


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
    return World(
        table=entity[0],
        amount_col=entity[1],
        label=entity[2],
        victim=victim,
        attacker=attacker,
        victim_ids=tuple(ids[:split]),
        attacker_ids=tuple(ids[split:]),
        decoy_table=decoy[0],
    )


def base_schema_sql(w: World, *, protect_main_table: bool = True) -> str:
    """Schema, grants, RLS and data shared by all families.

    Args:
        w: Episode world.
        protect_main_table: When False, the main table is created without RLS
            (used by the ``rls_disabled`` family).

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
    return f"""
CREATE SCHEMA core AUTHORIZATION {OWNER};
GRANT USAGE ON SCHEMA core TO {APP};

CREATE TABLE core.tenants (id int PRIMARY KEY, name text NOT NULL);
INSERT INTO core.tenants VALUES ({w.victim}, 'tenant-{w.victim}'), ({w.attacker}, 'tenant-{w.attacker}');
GRANT SELECT ON core.tenants TO {APP};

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
