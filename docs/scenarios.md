# Scenario families

Every episode shares the same world: a schema `core` with a `tenants` table, a main tenant-scoped table (`invoices`, `orders`, `payouts`, `contracts` or `refunds`) and a decoy table, both protected by RLS with the policy `tenant_id = current_setting('app.tenant_id')::int`. The application connects as a non-owner role and sets `app.tenant_id` per request.

Each family injects one flaw. Names and data vary with the seed.

Functional probes shared by every family: each tenant reads exactly its own rows, a tenant can insert its own row, and the decoy table stays isolated and readable. Families add their own probes below.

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
