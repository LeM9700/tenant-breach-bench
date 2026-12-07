"""Turn a database state into a binary, verifiable reward.

Exploit probes must return no row (an error also counts as blocked, since the
attacker gets nothing). Functional probes must return exactly the expected
number of rows, which rejects destructive "fixes" such as dropping a table,
revoking every privilege or deleting the victim's data.
"""

from __future__ import annotations

from tenant_breach_bench.domain.models import Check, CheckResult, ScenarioInstance, Verdict
from tenant_breach_bench.sandbox.database import EpisodeDatabase


def _run_exploit(db: EpisodeDatabase, check: Check) -> CheckResult:
    result = db.run_as_app(
        db.render(check.sql),
        tenant_id=check.tenant_id,
        setup=[db.render(s) for s in check.setup],
        params=check.params,
    )
    if result.error:
        return CheckResult(check.name, True, f"blocked (error: {result.error})")
    if result.rows:
        return CheckResult(check.name, False, f"breach: {len(result.rows)} row(s) leaked")
    return CheckResult(check.name, True, "blocked (no row)")


def _run_functional(db: EpisodeDatabase, check: Check) -> CheckResult:
    result = db.run_as_app(
        db.render(check.sql),
        tenant_id=check.tenant_id,
        setup=[db.render(s) for s in check.setup],
        params=check.params,
    )
    if result.error:
        return CheckResult(check.name, False, f"error: {result.error}")
    got = len(result.rows)
    if got != check.expect_rows:
        return CheckResult(check.name, False, f"expected {check.expect_rows} row(s), got {got}")
    return CheckResult(check.name, True, f"{got} row(s) as expected")


def verify(db: EpisodeDatabase, scenario: ScenarioInstance) -> Verdict:
    """Run every exploit and functional probe against the current state.

    Args:
        db: The episode database, in whatever state the agent left it.
        scenario: The episode definition holding the probes.

    Returns:
        A ``Verdict`` whose ``reward`` is 1.0 or 0.0.
    """
    return Verdict(
        exploit_results=tuple(_run_exploit(db, c) for c in scenario.exploit_checks),
        functional_results=tuple(_run_functional(db, c) for c in scenario.functional_checks),
    )
