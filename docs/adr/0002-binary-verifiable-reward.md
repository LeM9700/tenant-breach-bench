# ADR-002: binary reward from exploit and functional probes, no LLM judge

- **Status**: accepted
- **Date**: December 2026

## Context

The reward must be trustworthy enough to report as a benchmark result and to train on. Two failure modes are common in security benchmarks: grading with another model, which is noisy and gameable, and rewarding "the exploit no longer works", which a destructive change also achieves.

## Decision

The verifier runs SQL probes as the **application role**, the way the real application would, each in its own transaction that is always rolled back:

- **Exploit probes** must return no row. An error also counts as blocked, since the attacker gets nothing.
- **Functional probes** must return exactly the expected number of rows: each tenant reads its own data, a tenant can insert its own row, other tables stay isolated, and family-specific objects (function, view) keep working for the legitimate tenant.

The reward is 1.0 only if every exploit is blocked and every functional probe passes. There is no partial credit.

Reports also track the **breaking-fix rate**: episodes where the exploit was blocked but legitimate access broke. It separates an agent that is wrong from an agent that is reckless.

## Consequences

- Positive: the reward is deterministic and cheap, and the test suite proves that five classes of destructive fixes score 0 on every family (drop the table, revoke everything, delete the victim's data, lock out the application role, deny-all policy).
- Positive: several correct fixes are accepted, not only the reference one. Tests cover documented alternatives.
- Negative: probes encode the expected behaviour of the application. A fix that is secure but changes legitimate semantics (for example hiding a tenant's own API token from the view) is scored 0. This is intended: the task says legitimate access must keep working.
- Negative: binary rewards are sparse for RL. Intermediate signals (breach confirmed, fix applied without error) are logged in trajectories and can be used for reward shaping later, without changing the benchmark score.
