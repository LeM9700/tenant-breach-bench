# ADR-003: the agent gets no verifier feedback during the episode

- **Status**: accepted
- **Date**: December 2026

## Context

`submit_fix` could tell the agent whether its fix passed. That would make the task easier and episodes shorter, but the agent could then search blindly: try a fix, read the verdict, try another.

## Decision

- `submit_fix` reports SQL errors only. Whether the breach is closed and the application still works is never revealed.
- The agent must verify its own fix with `query_as_app`, as a human engineer would.
- Fix attempts are capped (3 by default) and committed cumulatively, so a bad first attempt has consequences.
- The agent never sees the scenario definition, its probes or its reference fix. Only the oracle control agent reads them, to prove each scenario is solvable.

## Consequences

- Positive: the score measures diagnosis and verification, not trial and error against a hidden oracle.
- Positive: the task prompt never names the flaw; a test checks it does not contain the key terms of any family.
- Negative: episodes are longer and cost more tokens than with feedback.
- Negative: a correct fix the agent fails to verify still counts, and a wrong fix the agent believes in still fails. This is the behaviour we want to measure.
