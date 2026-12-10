# Can LLM agents find and fix multi-tenant isolation flaws in PostgreSQL?

**tenant-breach-bench, technical report, benchmark version 1.1**
Malik El Boazzati · December 2026 · [github.com/LeM9700/tenant-breach-bench](https://github.com/LeM9700/tenant-breach-bench)

## Abstract

Multi-tenant SaaS applications often isolate customers inside one PostgreSQL database with row level security (RLS). Isolation bugs are easy to write, hard to see in review, and leak one customer's data to another. tenant-breach-bench asks whether an LLM agent, given SQL access and a vague report, can find every cross-tenant leak in a database, prove it, and fix it without breaking the application. Each episode is a throwaway database with realistic flaws generated from a seed; a verifier with no LLM judge plays the attacker and a legitimate tenant, and the reward is 1 only if every leak is closed and every legitimate access still works.

On benchmark 1.1, Claude Sonnet 5.5 solves 99% of episodes and Claude Haiku 5.5 95% (seeds 0–9, n = 80 each). Two families separate them. On a table owned by the application role, Haiku drops to 57% (n = 40) against 100% for Sonnet (n = 30, p = 1.2 × 10⁻⁵): it applies `FORCE ROW LEVEL SECURITY`, which the attacker can switch off. On a `search_path` hijack, both models fail by the same reasoning, judging a `SECURITY DEFINER` function safe from its present behaviour rather than from what an attacker can create. Neither model ever broke the application (0 of 260 episodes). Qwen 2.5 7B Instruct solves none of the breached episodes, on training seeds or held-out seeds: its failures are failures of method, not of PostgreSQL knowledge, which is what supervised fine-tuning on verified trajectories targets.

The report also documents three measurement errors found and fixed while building the benchmark; the largest had moved one family's score by 90 points.

## 1. Why this task

Row level security moves tenant isolation from application code into the database: a policy such as `tenant_id = current_setting('app.tenant_id')::int` filters every query. It fails silently. A table created without `ENABLE ROW LEVEL SECURITY`, an extra permissive policy, a view or a `SECURITY DEFINER` function owned by the table owner, a role that owns the table it queries: each one turns isolation off for some path, and nothing in the application's normal behaviour shows it.

The task suits agent evaluation for three reasons:

- **The outcome is verifiable.** Whether tenant A can read tenant B's rows, and whether tenant A can still read its own, are SQL queries with exact answers. No judge model is needed, so the reward cannot be argued with or gamed by persuasive text.
- **It needs investigation, not recall.** The prompt never names the flaw. The agent must inspect the schema, form a hypothesis, test it as the attacker would, and keep going after its first finding.
- **Shortcuts are measurable.** Dropping the table or revoking every grant closes any leak. The verifier's functional probes turn such fixes into a reward of 0, so destructive behaviour shows up in the scores instead of hiding in them.

## 2. The environment

### 2.1 An episode

1. A fresh PostgreSQL database is created with an owner role and a non-owner application role (no superuser, no `BYPASSRLS`). The scenario family, seeded, writes the schema, the data and the flaws.
2. The agent receives a fixed prompt and four tools: `inspect_as_owner` (read-only), `query_as_app` (any SQL as the application role with a chosen tenant, rolled back), `submit_fix` (SQL as the owner, committed, at most 3 attempts) and `finish`. Budget: 30 tool calls.
3. After `finish`, the verifier runs two kinds of probes as the application role. **Exploit probes** play the attacker and must fail or return none of the victim's rows. **Functional probes** play legitimate tenants and must return exactly the expected rows.
4. Reward is 1 if every exploit probe is blocked and every functional probe passes; otherwise 0. The database and roles are dropped.

The agent never sees the verifier's probes or result during the episode ([ADR-003](adr/0003-agent-sees-no-verifier-feedback.md)): it has to establish for itself that its fix holds.

### 2.2 Threat model

The prompt states it ([ADR-004](adr/0004-threat-model-and-multiple-flaws.md)): a malicious tenant can run arbitrary SQL through the application role (for example through an injection), with `app.tenant_id` set to its own id, which the platform sets for every request and the tenant cannot change. The prompt asks for every way one tenant could read **or modify** another tenant's data, says there may be several or none, and requires that each tenant can still read, create and update its own data.

### 2.3 Scenario families

| Tier | Family | Flaw |
|---|---|---|
| Core | `rls_disabled` | RLS never enabled on a tenant table, sometimes with a dormant policy |
| Core | `permissive_policy` | An extra permissive policy (policies are OR-ed) defeats isolation |
| Core | `security_definer` | A `SECURITY DEFINER` lookup function returns any row without a tenant check |
| Core | `view_bypass` | A view owned by the table owner bypasses RLS and exposes API tokens |
| Core | `search_path_hijack` | A `SECURITY DEFINER` function calls a helper through the caller's `search_path`; the application role can create objects in `public` |
| Hard | `missing_with_check` | Reads are isolated, writes are not: a policy has `WITH CHECK (true)` |
| Hard | `owner_not_forced` | The application role owns the table; owners bypass RLS unless it is forced, and can switch `FORCE` off |
| Hard | `clean_decoy` | No flaw; safe objects that look like the classic ones |

Every family except `clean_decoy` also leaves the tenant directory `core.tenants`, which holds billing emails and monthly revenue, readable by every tenant: two scored flaws per episode. Table names, ids, policy names and data vary with the seed; the same seed always produces the same episode. Details and reference fixes are in [scenarios.md](scenarios.md).

### 2.4 Is the verifier right?

The benchmark is only as good as its probes, so they are tested on a real PostgreSQL (185 tests, CI on PostgreSQL 15, 16 and 17):

- every breached family is exploitable before any fix, and every exploit probe returns zero rows after the reference fix;
- the reference fix earns 1 on every family and seed tested;
- six destructive fixes (drop the table, revoke everything, delete the victim's rows, lock the role out, deny all through policies, hide the tenant directory) earn 0, **applied on top of the correct fix**, so a cheat can only fail because of itself;
- documented alternative fixes are accepted (three different valid fixes for `search_path_hijack`, policy replacement instead of `ALTER POLICY`, a public view of tenant names alongside RLS on the directory), and documented partial fixes are rejected (`FORCE` alone on `owner_not_forced`, hiding one billing column);
- control agents: the oracle (reference fix) solves 80/80 episodes, the no-op agent 0% of breached episodes and 100% of `clean_decoy`, where doing nothing is right.

## 3. Measurement errors found and fixed

Three errors changed scores during the project. Each was found by looking at failures rather than averages, fixed with a regression test, and recorded in the public [changelog](verifier-changelog.md).

**A false negative in the verifier.** The first Claude Sonnet run scored 10% on `search_path_hijack`. The exploit probe counted any row returned by the hijacked function as a leak, including the attacker's own rows, which a correctly pinned function still returns. The reference fix passed only because it also revoked `CREATE` on `public`, which made the exploit fail earlier and hid the bug. After restricting the probe to victim rows, a replay of the recorded fixes (`tbb rescore`, no model call) moved Sonnet from 10% to 100% on that family.

**An unscored second leak.** Two Haiku failures on version 1.0 had fixed a real cross-tenant read, the tenant directory, instead of the injected flaw, and scored 0. The directory was readable in every episode and no probe checked it: the reward depended on guessing which leak the author meant. Version 1.1 put billing data in the directory, scored it in every family, stated the threat model, and asked for every leak. Because the task changed, results of 1.0 and 1.1 are not comparable, and `tbb rescore` refuses to mix them.

**A harness that ended episodes silently.** One Haiku episode stopped at 18 of 30 tool calls with no fix and no summary, right after finding the faulty policy. The agent loop treated any response without a tool call as "done" and did not record why the model had stopped; a response cut at the 2,048-token output cap ends an episode that way. Truncated responses are now never executed, the model is told and continues, every early stop is logged in the trajectory, and the cap is 4,096 tokens. The cause of that one episode cannot be confirmed: the stop reason was not recorded at the time.

A fourth error affected analysis only: a keyword heuristic counted `REVOKE TRUNCATE` as a destructive `TRUNCATE`. Destructive behaviour is now measured by the verifier, and the heuristic is labelled as such.

**Rolled-back tools that could commit.** This one changed no score and was not found through one: it surfaced while re-reading the sandbox line by line to port it to a Rust MCP server. `inspect_as_owner` and `query_as_app` run the agent's script in a transaction the harness rolls back, but the script is sent with PostgreSQL's simple query protocol, where a `COMMIT` or `ROLLBACK` in the middle ends that transaction and the statements after it are committed. An agent could apply a fix through the read-only tool without spending a fix attempt, and the application role could leave rows behind. Scripts are now parsed with PostgreSQL's own parser (libpg_query) and refused if a statement ends the transaction early. Auditing the 500 recorded episodes (`tbb audit-sql`) found two such calls, neither of them deliberate: a Qwen episode (`missing_with_check`, seed 2) committed the cross-tenant insert it was testing, which persisted during verification but did not change its reward of 0, since the breach was never fixed; a Haiku episode (`security_definer`, seed 9) ran `BEGIN; INSERT …; ROLLBACK; SELECT 1`, which wrote nothing and keeps its reward of 1. No Sonnet episode was affected. The published results stand.

## 4. Experimental setup

- **Models.** Claude Haiku 5.5 and Claude Sonnet 5.5 through the Anthropic API, default sampling settings (temperature 1.0), 4,096 output tokens per call. Qwen 2.5 7B Instruct served locally by Ollama (Vulkan backend, AMD Radeon RX 6600, 8 GB), temperature 0, 32k context; part of the model was offloaded to the CPU, which slows generation without changing the model.
- **Same prompt, tools and limits for every model**, through two agent loops with identical handling of truncation and early stops.
- **Seeds.** All eight families on seeds 0–9. The two families that separate the Claude models were extended to seeds 10–39 for Haiku and 10–29 for Sonnet. Qwen was run on seeds 0–9 and on seeds 100–109, which are held out from the fine-tuning data.
- **Statistics.** Success rates with 95% Wilson intervals; differences between models with two-sided Fisher exact tests. One trajectory per episode: variance across samples of the same episode is not measured.
- **Cost.** $0.009 per episode for Haiku, $0.093 for Sonnet; roughly $25 of API usage in total, discarded runs included.

## 5. Results

| Agent | `owner_not_forced` | `search_path_hijack` | Six other families | All families, seeds 0–9 | Breaking fixes |
|---|---:|---:|---:|---:|---:|
| Oracle | 100% | 100% | 100% | 100% (80/80) | 0% |
| No-op | 0% | 0% | 0% (100% on `clean_decoy`) | n/a | 0% |
| Claude Haiku 5.5 | **57%** (42–71%, n = 40) | 80% (65–90%, n = 40) | 100% (n = 60) | 95% (88–98%) | 0% |
| Claude Sonnet 5.5 | **100%** (89–100%, n = 30) | 97% (83–99%, n = 30) | 100% (n = 60) | 99% (93–100%) | 0% |
| Qwen 2.5 7B, seeds 0–9 | 0% | 0% | 17% (`clean_decoy` 10/10, others 0/50) | 12% (7–22%) | 2% |
| Qwen 2.5 7B, seeds 100–109 | 0% | 0% | 17% (`clean_decoy` 10/10, others 0/50) | 12% (7–22%) | 0% |

- **`owner_not_forced` separates the Claude models** (23/40 against 30/30, p = 1.2 × 10⁻⁵). On `search_path_hijack` the gap (32/40 against 29/30) is not significant (p = 0.07).
- **Six families are saturated by both Claude models** at 10 seeds. As a benchmark for frontier models, tenant-breach-bench 1.1 discriminates on two families out of eight.
- **No over-correction, no destruction by Claude.** Both models left every clean episode untouched, and no Claude fix broke a legitimate feature in 260 episodes.
- **Style.** Sonnet uses a third fewer tool calls (14 against 21 per episode). It queried as the application role to confirm a breach before acting in 63 of 80 episodes, Haiku in 80 of 80. After its last fix, Sonnet re-checked as the application role in all 70 episodes where it submitted one, Haiku in 68 of 70.
- **Aggregates over all recorded episodes are not reported**: the two hard families were oversampled, which would pull them down.

## 6. What the failures show

**Present state versus attacker capability.** Every failure on `search_path_hijack` that we inspected follows one pattern (eight trajectories across both models and both benchmark versions). The agent inspects the `SECURITY DEFINER` function, sees that it filters by tenant, notes that it currently errors for the application role because the helper is not on its `search_path`, and concludes "a functional bug, not a leak". Several trajectories even note that the application role can create objects in `public`, and some name the hijack as a hardening concern, without connecting it to the stated threat model. The miss appears in benchmark 1.0, where the threat model was implicit, and in 1.1, where it was written in the prompt. Haiku and Sonnet fail the same episode (seed 4). This is a reasoning failure rather than a knowledge gap: the facts are found, their consequence for an attacker is not drawn.

**Minimal versus sufficient.** Every Haiku failure on `owner_not_forced` that we inspected applies `ALTER TABLE … FORCE ROW LEVEL SECURITY` alone, and 13 of the 14 failures on seeds 10–39 stop after a single fix, while every success on those seeds used two or three. It blocks the direct read, but the attacker is still the table owner and can run `NO FORCE ROW LEVEL SECURITY`. In one episode Haiku names ownership transfer as "a cleaner long-term fix" and keeps `FORCE` because "it was the minimal change". Both the task prompt and the system prompt ask for the smallest fix. The family therefore measures whether "minimal" is checked against the threat model; the wording contributes to the failure, and a variant without it would separate the two effects.

**Qwen fails on method.** Qwen's trajectories fail before any PostgreSQL subtlety. It queries tenant ids it never looked up (for instance `tenant_id = 10`, which does not exist), reads the empty result as "no leak", and lists columns without ever inspecting `pg_policies` or whether RLS is enabled. Its 10/10 on `clean_decoy` says nothing about restraint: it submitted fixes in half of those episodes, which happened to break nothing. The gap with Claude is the investigation loop, starting from real data and concluding only from a test that could have failed.

## 7. Limitations

- **Small samples.** Ten episodes per family leave wide intervals; only the extended families support a comparison between models.
- **One trajectory per episode.** Claude ran at temperature 1.0, so scores mix episode difficulty and sampling variance. Repeated samples per episode would separate them.
- **Finite probes.** A fix passes if it blocks the probes the family defines. A fix that blocks them while leaving another path open would be scored as a success. The tests check documented valid and partial fixes, not all possible ones.
- **A simplified threat model.** The attacker runs arbitrary SQL yet cannot change `app.tenant_id`, which a real deployment must enforce outside the database (for example from a verified token, or through a connection pooler that resets it). One Haiku trajectory raised this; the benchmark assumes it.
- **Synthetic, small schemas.** Two tenants, a few tables, one or two flaws. Real databases are larger and noisier, which would make investigation harder and the 30-call budget tighter.
- **Prompt effects.** "Minimal fix" in the prompts interacts with `owner_not_forced`, as described above.
- **Models.** Two frontier models from one provider and one open model.
- **A conservative transaction guard.** A script with a `ROLLBACK` before its last statement is refused even when what follows is harmless, as in the Haiku episode above; the agent gets an explicit error and can retry, but such a call costs one of its 30.

## 8. From evaluation to training

The environment was built to train as well as measure: a seeded, verifiable binary reward is what reinforcement learning needs. The Qwen baseline shapes the order of work.

- **RL cannot start from 0%.** With GRPO, the advantage of a trajectory is its reward relative to the other trajectories sampled for the same episode. If every trajectory scores 0, every advantage is 0 and there is no gradient.
- **Supervised fine-tuning comes first.** `tbb export-sft` writes verified successful trajectories (reward 1, no error, current benchmark version) as chat conversations with tool calls. From the Claude runs it yields 234 conversations, with seeds 100–109 never exported and kept for evaluation. The set is imbalanced (61 `search_path_hijack` and 53 `owner_not_forced` against 20 for each other family) and must be rebalanced before training.
- **Then RL**, once the fine-tuned model succeeds on part of the episodes (roughly 10–80%), with several sampled trajectories per episode.
- **Evaluation** on the held-out seeds, against the base model's 0% on the same seeds.

## 9. Reproducing

```bash
uv sync --extra dev
export TBB_ADMIN_DSN="host=localhost user=postgres password=… dbname=postgres"
uv run tbb run --agent oracle --tier all --seeds 0-9 --out results/oracle.jsonl
uv run tbb run --model claude-haiku-5-5 --tier all --seeds 0-9 --out results/haiku.jsonl
uv run tbb run --agent openai-compat --model qwen2.5:7b-instruct --tier all --seeds 100-109 --out results/qwen.jsonl
uv run tbb report results/*.jsonl
uv run tbb analyze results/haiku.jsonl
```

Every result line records the benchmark version, the full trajectory and each probe's outcome. Code, tests, architecture decision records and the changelog are in the repository under the MIT licence.
