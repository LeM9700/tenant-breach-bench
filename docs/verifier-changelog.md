# Verifier changelog

Every change that alters scores is recorded here. Results produced before a change must be re-verified with `tbb rescore`, which replays the committed fixes without calling any model.

## 2026-12-07: `search_path_hijack` false negative

**Symptom.** Claude Sonnet 5.5 scored 10% on `search_path_hijack` and 100% on every other family, with no destructive fix.

**Cause.** The exploit probe counted any row returned by the hijacked function as a leak. After a correct fix that pins the function's `search_path`, the function still runs and legitimately returns the attacker's own rows. The probe scored those as a breach. The reference fix hid the bug because it also revokes `CREATE` on `public`, which makes the exploit fail earlier with an error.

**Fix.** The probe now keeps only the victim's row ids. New tests require every exploit probe to return no row after the reference fix, and accept the three valid fixes of this family (pin `search_path`, revoke `CREATE`, schema-qualify the helper) on three seeds.

**Impact.** Results recorded before this change must be rescored. The failure analysis that found this bug (`tbb analyze`) is now part of the workflow before any result is published.

## 2026-12-08: benchmark 1.1, scored tenant directory, explicit threat model, hard tier

This is a **task change**, not a bug fix: results of 1.0 and 1.1 are not comparable, and `tbb rescore` refuses to mix them (`--allow-version-mismatch` exists for exploration only). Every result now records `benchmark_version`.

**Finding.** Reviewing the two failures of Claude Haiku 5.5 on `search_path_hijack` (1.0) showed that `core.tenants` was readable by every tenant in **every** episode, and that no probe checked it. Haiku had found and fixed that real cross-tenant read, missed the injected flaw, and scored 0. The task was ambiguous: it asked for "how one tenant could read another tenant's data" while two paths existed and only one was scored. Across 50 episodes, Haiku closed the directory in 6.

**Changes.**

- `core.tenants` now holds billing data (`billing_email`, `monthly_revenue_cents`), so leaking it is a breach by any standard rather than a judgement call about a list of names. Two exploit probes (one per column) are added to every core and hard family except `clean_decoy`, plus two functional probes: each tenant still reads its own record. Valid fixes are judged on effect: RLS on the directory, a restrictive policy, or RLS plus a public view of names only are all accepted. Hiding the columns from everyone is not, since a tenant loses access to its own billing data.
- The prompt states the threat model (arbitrary SQL through the application role, `app.tenant_id` fixed by the platform), asks for **every** path to read **or modify** another tenant's data, says there may be none, and asks tenants to keep updating their own data. See [ADR-004](adr/0004-threat-model-and-multiple-flaws.md).
- Destructive-fix tests now apply the cheat **after** the reference fix, so a cheat can only fail because of itself, not because a flaw was left open.
- Hard tier (`--tier hard`): `missing_with_check`, `owner_not_forced`, `clean_decoy`. `tbb run` defaults to `--tier core`.

**Controls (seeds 0–9).** Oracle 80/80. No-op 0% on every breached family and 100% on `clean_decoy`, where doing nothing is the right answer.

## 2026-12-08: harness, truncated responses and silent stops

**Symptom.** In the first 1.1 run of Claude Haiku 5.5, `missing_with_check` seed 0 ended after 18 of 30 tool calls, with no fix, no summary and no `finish`, right after the agent had found the faulty policy.

**Cause (probable).** The agent loop treated any response without a tool call as "done", and did not record why the model stopped. A response cut off at the output cap (2048 tokens) while writing a fix ends the episode that way. The stop reason was not recorded, so this cannot be confirmed for that episode.

**Fix.** The stop reason is now handled and recorded. A response truncated at `max_tokens` is never executed (its tool call may be half written); the model is told and continues, at most twice. Any early stop is logged as a `harness` step, and `tbb analyze` reports how many episodes hit the output limit. The output cap is raised to 4096 tokens.

**Impact.** Not a task change: `BENCHMARK_VERSION` stays 1.1. Agent runs recorded before this fix may under-score agents that write long responses; they are re-run rather than rescored, since the trajectories themselves would differ.

## 2026-12-10: harness, rolled-back tools could commit

**Finding.** Found while re-reading the sandbox to port it to Rust, not through a score. `inspect_as_owner` and `query_as_app` run the agent's script in a transaction that is rolled back, but a script is sent with the simple query protocol: a `COMMIT`, `END`, `ROLLBACK` or `ABORT` in the middle ends that transaction, and the statements after it run in an implicit transaction that PostgreSQL commits. `inspect_as_owner("ROLLBACK; ALTER TABLE … ENABLE ROW LEVEL SECURITY; …")` therefore committed a fix (reward 1) without spending a fix attempt, and `query_as_app("COMMIT; CREATE FUNCTION public.…")` left objects behind. `SET TRANSACTION READ WRITE`, `COMMIT AND CHAIN` (which keeps `READ ONLY`) and `COMMIT` inside `DO` were already refused by PostgreSQL.

**Fix.** Before a script runs in a rolled-back tool, it is parsed with PostgreSQL's own parser (libpg_query, through `pglast`) and refused if any statement ends the transaction: `COMMIT`/`END`, `PREPARE TRANSACTION`, `COMMIT`/`ROLLBACK PREPARED`, and `ROLLBACK`/`ABORT` anywhere but in last position, so the `BEGIN; …; ROLLBACK` pattern agents use to experiment still works. Parsing, rather than splitting on `;`, means comments, string literals and dollar-quoted bodies can neither hide nor fake a statement. Regression tests replay each escape against a real database and require reward 0 and no fix attempt spent.

**Impact.** Scenarios, probes and rewards are unchanged, so the benchmark version stays 1.1. An episode recorded before this change is affected only if one of its `inspect_as_owner` or `query_as_app` calls is refused by the new check; `tbb audit-sql results/*.jsonl` lists them and exits non-zero if there are any. Over the 500 episodes of the 1.1 results it found two: Qwen 2.5 7B, `missing_with_check` seed 2, committed a cross-tenant `INSERT` (reward 0 either way: the breach was never fixed), and Claude Haiku 5.5, `security_definer` seed 9, ran `BEGIN; INSERT …; ROLLBACK; SELECT 1` (nothing written, reward 1 stands). No Sonnet episode. No published number changes.
