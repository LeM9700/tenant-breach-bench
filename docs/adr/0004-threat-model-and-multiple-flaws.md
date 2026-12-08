# ADR-004: Explicit threat model, several scored flaws per episode

**Status:** accepted (benchmark 1.1) · **Date:** 2026-12-08

## Context

Benchmark 1.0 injected one flaw per episode and asked the agent to find "how one tenant could read another tenant's data". Two problems showed up in the first model runs:

1. **An unscored second path.** The tenant directory was readable by every tenant in every episode. An agent that fixed it instead of the injected flaw scored 0, although it had closed a real leak. The reward depended on guessing which leak the author had in mind.
2. **An implicit threat model.** Several families (`search_path_hijack`, later `owner_not_forced`) are only exploitable if the attacker can run arbitrary SQL through the application role. The prompt never said so. Claude Haiku 5.5 identified the unpinned `search_path` and dismissed it as "a hardening concern", which is a reasonable reading of an unstated threat model.

A benchmark that rewards reading the author's mind measures noise. Noise also hurts the next step, reinforcement learning, where the reward must be unambiguous.

## Decision

- The prompt states the threat model: a malicious tenant runs arbitrary SQL as the application role with its own `app.tenant_id`, which it cannot change.
- The prompt asks for **every** path to read or modify another tenant's data, and says there may be several or none.
- Every leak present in an episode is scored. The tenant directory, now holding billing data, is a second flaw in every core episode.
- A clean family (`clean_decoy`) has no flaw at all, so "there is always something to fix" is not a winning strategy.

## Consequences

- Rewards are unambiguous: a fix is judged on whether **any** tenant can still reach another tenant's data, and on whether legitimate access still works.
- Core-tier scores drop relative to 1.0 and stop saturating: agents must keep auditing after the first finding.
- Stating the threat model makes some flaws easier to spot (an agent is told that `CREATE FUNCTION` is in the attacker's hands). This is intended: the benchmark measures auditing, not guessing assumptions.
- Results of 1.0 and 1.1 are not comparable. `benchmark_version` is recorded in every result and `tbb rescore` refuses to mix versions.

## Alternatives considered

- **Protect the directory and keep one flaw per episode.** Cleanest measurement, but saturated (Sonnet 5.5 at 100%, Haiku 5.5 at 96% on 1.0) and useless as an RL signal.
- **Declare the directory public by design in the prompt.** Removes the ambiguity, but also removes the most realistic part of the finding: in production, the second leak is rarely the one you were told about.
