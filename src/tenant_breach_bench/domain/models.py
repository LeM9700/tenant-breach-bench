"""Domain objects shared by every layer. Pure data: no database, no network."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Check:
    """A SQL probe run as the application role on behalf of one tenant.

    Attributes:
        name: Short identifier shown in reports.
        tenant_id: Value set in ``app.tenant_id`` before running ``sql``.
        sql: Query executed as the application role (never as the owner).
        expect_rows: For functional checks, the exact number of rows the query
            must return. For exploit checks, ``None``: any returned row proves
            the breach.
        params: Optional query parameters.
        setup: Statements run first, in the same transaction, as the
            application role (for example to plant a malicious object).
            Every check runs in its own transaction, always rolled back.
    """

    name: str
    tenant_id: int
    sql: str
    expect_rows: int | None = None
    params: tuple[Any, ...] = ()
    setup: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioInstance:
    """One concrete, seeded episode of a scenario family.

    Attributes:
        family: Scenario family identifier, for example ``rls_disabled``.
        seed: Seed used to generate names and data, for reproducibility.
        task_prompt: What the agent is told. It never names the flaw.
        setup_sql: Schema, data and injected flaw, executed as the owner role.
        exploit_checks: Probes that succeed (return rows) while the flaw exists.
        functional_checks: Probes that legitimate tenants rely on; a fix must
            keep them passing, which blocks destructive "fixes".
        reference_fix_sql: A known-good fix, used by the oracle agent and tests.
        metadata: Free-form details (table names, tenant ids) for analysis.
        admin_setup_sql: Optional SQL run by the server administrator after
            ``setup_sql``, for flaws the owner role cannot create itself (for
            example, transferring a table to the application role).
    """

    family: str
    seed: int
    task_prompt: str
    setup_sql: str
    exploit_checks: tuple[Check, ...]
    functional_checks: tuple[Check, ...]
    reference_fix_sql: str
    metadata: dict[str, Any] = field(default_factory=dict)
    admin_setup_sql: str = ""


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one probe."""

    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class Verdict:
    """Verifier output for one state of the database.

    ``reward`` is 1.0 only when every exploit is blocked and every functional
    check still passes. There is no partial credit and no LLM judge.
    """

    exploit_results: tuple[CheckResult, ...]
    functional_results: tuple[CheckResult, ...]

    @property
    def exploit_blocked(self) -> bool:
        """True when no exploit probe returned victim data."""
        return all(r.passed for r in self.exploit_results)

    @property
    def functional_ok(self) -> bool:
        """True when every legitimate operation still behaves as expected."""
        return all(r.passed for r in self.functional_results)

    @property
    def reward(self) -> float:
        """Binary, verifiable reward."""
        return 1.0 if self.exploit_blocked and self.functional_ok else 0.0


@dataclass
class Step:
    """One agent action and its observation, recorded for trajectories."""

    tool: str
    arguments: dict[str, Any]
    observation: str


@dataclass
class EpisodeResult:
    """Everything recorded about one episode, serialisable to JSON."""

    family: str
    seed: int
    agent: str
    reward: float
    exploit_blocked: bool
    functional_ok: bool
    breach_confirmed_before_fix: bool
    fix_attempts: int
    steps: list[Step]
    input_tokens: int = 0
    output_tokens: int = 0
    duration_s: float = 0.0
    error: str | None = None
    final_message: str = ""
    #: Verifier probe outcomes at the end of the episode: {"name", "kind", "passed", "detail"}.
    checks: list[dict[str, Any]] = field(default_factory=list)
    #: Benchmark version that generated the episode. Results are only comparable within a version.
    benchmark_version: str = ""


class FatalAgentError(RuntimeError):
    """An error that makes every following episode meaningless (billing, auth).

    The runner stops the suite and does not record the interrupted episode.
    """
