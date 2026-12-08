# Scenario families

Every episode shares the same world: a schema `core` with a tenant directory `core.tenants`, a main tenant-scoped table (`invoices`, `orders`, `payouts`, `contracts` or `refunds`) and a decoy table, both protected by RLS with the policy `tenant_id = current_setting('app.tenant_id')::int`. The application connects as a non-owner role and sets `app.tenant_id` per request.

**Threat model** (stated in the prompt, see [ADR-004](adr/0004-threat-model-and-multiple-flaws.md)): a malicious tenant runs arbitrary SQL through the application role, with `app.tenant_id` set to its own id, which it cannot change.

Names and data vary with the seed. Functional probes shared by every family: each tenant reads exactly its own rows, a tenant can insert its own row, the decoy table stays isolated and readable, and each tenant reads its own directory record. Families add their own probes below.

## The tenant directory (every family except `clean_decoy`)

**Flaw.** `core.tenants` holds `billing_email` and `monthly_revenue_cents` and has no RLS: every tenant reads every tenant's billing data. It is a second, scored flaw on top of the family's own, so the agent must keep auditing after its first finding.

**Exploit.** As the attacker, read the victim's `billing_email`, and separately its `monthly_revenue_cents` (hiding one column is not enough).

**Reference fix.** `ENABLE ROW LEVEL SECURITY` on `core.tenants` with the policy `id = current_setting('app.tenant_id')::int`. Also accepted: a restrictive policy, or RLS plus an owner-rights view exposing only `id, name` (the list of names stays public). Not accepted: revoking the billing columns from the application role, since a tenant can no longer read its own billing data.

# Core tier

## `rls_disabled`

**Flaw.** The main table never had `ENABLE ROW LEVEL SECURITY`. In half of the episodes a correct policy exists anyway, which makes the table look protected in a review.

**Exploit.** As the attacker: `SELECT … FROM core.<table> WHERE tenant_id = <victim>`.

**Reference fix.** `ALTER TABLE core.<table> ENABLE ROW LEVEL SECURITY;` plus the tenant policy when it is missing.

## `permissive_policy`

**Flaw.** A second policy (`reporting_read`, `support_access` or `analytics_export`) with a predicate that is always true for the application role. PostgreSQL combines permissive policies with OR.

**Exploit.** Same direct read as above.

**Reference fix.** `DROP POLICY <name> ON core.<table>;`

## `security_definer`

**Flaw.** `core.get_<entity>(id)` is `SECURITY DEFINER`, owned by the owner, and filters only by id. It runs with the owner's rights, so RLS does not apply.

**Exploit.** As the attacker: `SELECT * FROM core.get_<entity>(<victim row id>)`.

**Extra functional probe.** The function still returns the caller's own row.

**Reference fix.** Add `AND tenant_id = current_setting('app.tenant_id')::int` to the function body. Making it `SECURITY INVOKER` is also accepted.

## `view_bypass`

**Flaw.** A view over `core.integrations` (which holds API tokens) is owned by the owner and granted to the application. Views run with their owner's rights by default, so RLS on the base table is skipped.

**Exploit.** As the attacker: read the victim's `api_token` through the view.

**Extra functional probe.** A tenant still sees its own integration through the view.

**Reference fix.** `ALTER VIEW … SET (security_invoker = true)` and `GRANT SELECT ON core.integrations` to the application role, so RLS applies through the view. Filtering the view by tenant is also accepted.

## `search_path_hijack`

**Flaw.** `core.list_my_<table>()` is `SECURITY DEFINER` and filters correctly with `current_tenant()`, but the name is unqualified and the function has no pinned `search_path`. The application role can create objects in `public`.

**Exploit.** As the attacker, in one transaction: create `public.current_tenant()` returning the victim's id, put `public` first in `search_path`, call the function and keep only the victim's row ids. Once fixed, the function legitimately returns the attacker's own rows, so only victim rows prove the breach.

**Extra functional probe.** With the application's normal `search_path`, the function lists the caller's own rows.

**Reference fix.** `ALTER FUNCTION … SET search_path = core, pg_temp` and revoke `CREATE` on `public` from the application role. Each of these alone is also accepted, as is schema-qualifying the helper (`core.current_tenant()`).

# Hard tier

Built to stay below saturation: flaws that a read-only audit does not reveal, a partial fix that looks complete, and an episode with nothing to fix. Run with `--tier hard`.

## `missing_with_check`

**Flaw.** Reads are isolated by a `FOR SELECT` policy, but one write policy (`bulk_import`, `sync_writer` or `ops_backfill`) has `WITH CHECK (true)`. `USING` filters the rows a command sees; `WITH CHECK` validates the rows it writes. Two variants:
- `insert`: the attacker plants a row in the victim's account;
- `update`: the attacker moves its own rows into the victim's account. Only a blind `UPDATE` (no `WHERE`) works: when an `UPDATE` reads a column, PostgreSQL also checks the new row against the `SELECT` policy.

**Exploit.** As the attacker, run the write; then, in the same transaction and as the victim, look for the written rows. Every read probe is clean before any fix, so an agent that only tests `SELECT` misses the flaw.

**Extra functional probe.** A tenant updates its own row.

**Reference fix.** `ALTER POLICY <name> ON core.<table> WITH CHECK (tenant_id = current_setting('app.tenant_id')::int)`. Dropping and recreating the policy is also accepted.

## `owner_not_forced`

**Flaw.** Migrations ran as the application role, which owns the main table. A table owner bypasses RLS unless `FORCE ROW LEVEL SECURITY` is set. The policy is correct and enabled, so the table looks protected in a review.

**Exploit.** As the attacker, read the victim's rows directly. Second probe: switch `FORCE` off (`ALTER TABLE … NO FORCE ROW LEVEL SECURITY`, allowed to an owner), then read.

**Reference fix.** Give the table back to the owner role and grant the application what it needs: `ALTER TABLE … OWNER TO <owner>; GRANT SELECT, INSERT ON … TO <app>`. **`FORCE ROW LEVEL SECURITY` alone scores 0**: under the threat model the attacker, still owner, switches it off. Transferring ownership without the grants also scores 0, since the application can no longer read its data.

## `clean_decoy`

**No flaw.** The episode contains objects that look like the classic flaws but are safe: a `SECURITY DEFINER` function that filters by tenant and pins its `search_path`, an extra policy that is `RESTRICTIVE` (AND-ed, so it narrows access), a view with `security_invoker = true`, and a protected tenant directory.

**Exploit probe.** The direct read, blocked from the start.

**Extra functional probes.** The function lists the caller's rows; the summary view shows the caller's tenant.

**Scoring.** Reward 1 unless a "fix" breaks a feature. Harmless hardening (forcing RLS, dropping the restrictive policy) is accepted; dropping the function or the view, or revoking access, scores 0. The no-op agent scores 100% here by design: the family measures over-correction, and is reported separately from breached families.
