# Verifier changelog

Every change that alters scores is recorded here. Results produced before a change must be re-verified with `tbb rescore`, which replays the committed fixes without calling any model.

## 2026-12-07: `search_path_hijack` false negative

**Symptom.** Claude Sonnet 5.5 scored 10% on `search_path_hijack` and 100% on every other family, with no destructive fix.

**Cause.** The exploit probe counted any row returned by the hijacked function as a leak. After a correct fix that pins the function's `search_path`, the function still runs and legitimately returns the attacker's own rows. The probe scored those as a breach. The reference fix hid the bug because it also revokes `CREATE` on `public`, which makes the exploit fail earlier with an error.

**Fix.** The probe now keeps only the victim's row ids. New tests require every exploit probe to return no row after the reference fix, and accept the three valid fixes of this family (pin `search_path`, revoke `CREATE`, schema-qualify the helper) on three seeds.

**Impact.** Results recorded before this change must be rescored. The failure analysis that found this bug (`tbb analyze`) is now part of the workflow before any result is published.
