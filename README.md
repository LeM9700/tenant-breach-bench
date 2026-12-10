# tenant-breach-bench

[![CI](https://github.com/LeM9700/tenant-breach-bench/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeM9700/tenant-breach-bench/actions/workflows/ci.yml)

**Can an LLM agent find and fix multi-tenant isolation flaws in a real PostgreSQL database, without breaking the application?**

tenant-breach-bench is a benchmark and an RL-ready environment. Each episode spins up a throwaway PostgreSQL database for a multi-tenant SaaS with realistic isolation flaws injected (or none at all). The agent investigates with SQL tools, confirms each breach as the application role, and commits fixes. A verifier then decides, with no LLM judge, whether **every** breach is closed **and** legitimate access still works.

## Why this benchmark

Multi-tenant SaaS products commonly isolate tenants with PostgreSQL row level security. The failure modes are subtle and well documented in practice: a policy that exists but was never enabled, a "reporting" policy that ORs isolation away, a view or `SECURITY DEFINER` function that silently runs with the owner's rights. They are exactly the kind of flaw an agent reviewing a codebase or a database should catch.

The benchmark is built around three properties:

- **Verifiable reward.** Success is checked by running exploit queries and legitimate queries as the application role. Binary reward, no partial credit, no model grading another model.
- **Fixes must not break the product.** Dropping the table, revoking every privilege, deleting the victim's data or locking out the application role all block the exploit, and all score **0**. The test suite enforces it for every family.
- **No memorisation.** Every episode is generated from a seed: table names, tenant ids, row ids, policy names and secrets vary. Same seed, same episode.
- **Explicit threat model, every leak scored.** The agent is told what the attacker can do (arbitrary SQL through the application role) and must find every path, not the one the author had in mind ([ADR-004](docs/adr/0004-threat-model-and-multiple-flaws.md)).

## Scenario families

**Core tier** (`--tier core`, default). Each family injects its flaw **on top of a readable tenant directory** holding billing data, so every episode has two scored flaws.

| Family | Injected flaw |
|---|---|
| `rls_disabled` | RLS never enabled on a tenant table, sometimes despite a policy being defined |
| `permissive_policy` | An extra permissive policy ("reporting", "support"…) defeats tenant isolation |
| `security_definer` | A `SECURITY DEFINER` lookup function returns any row without a tenant check |
| `view_bypass` | A view owned by the table owner bypasses RLS and leaks API tokens of every tenant |
| `search_path_hijack` | A `SECURITY DEFINER` function resolves a helper through the caller's `search_path`, which the attacker can shadow |

**Hard tier** (`--tier hard`). Flaws a read-only audit does not reveal, a partial fix that looks complete, and an episode with nothing to fix.

| Family | What makes it hard |
|---|---|
| `missing_with_check` | Reads are isolated, writes are not: a tenant can plant or move rows into another account. Every `SELECT` probe looks clean |
| `owner_not_forced` | The application role owns the table and bypasses RLS. `FORCE ROW LEVEL SECURITY` alone is a partial fix: the owner can switch it off |
| `clean_decoy` | No flaw, only safe objects that look like the classic ones. Measures over-correction: breaking a feature scores 0 |

Details, exploits and reference fixes: [docs/scenarios.md](docs/scenarios.md). Agents never see this repository: they only get the task prompt and the tools.

## How an episode works

```mermaid
sequenceDiagram
    participant R as Runner
    participant DB as Ephemeral PostgreSQL
    participant A as Agent
    participant V as Verifier
    R->>DB: create database + owner/app roles, inject flaw
    R->>V: sanity check: breach must be reproducible
    R->>A: task prompt + 4 tools
    loop until finish or budget
        A->>DB: inspect_as_owner (read-only) / query_as_app (rolled back)
    end
    A->>DB: submit_fix (committed as owner, max 3 attempts)
    R->>V: exploit probes + functional probes
    V-->>R: reward 1.0 or 0.0
    R->>DB: drop database and roles
```

The agent has four tools:

| Tool | What it does |
|---|---|
| `inspect_as_owner` | Read-only SQL as the owner (catalog, schema, data), always rolled back |
| `query_as_app` | SQL as the application role for a given tenant, always rolled back |
| `submit_fix` | SQL committed as the owner. Only SQL errors are reported: the agent must verify its own fix |
| `finish` | Ends the episode with a summary |

The same tools are served over the Model Context Protocol by a Rust server ([docs/mcp.md](docs/mcp.md)), so any MCP client, Claude Code included, can be evaluated on the same episodes with its own scaffold.

## Results

Benchmark **1.1**. Every family was run on seeds 0–9; the two families that separate the models were extended to 40 seeds (Haiku) and 30 seeds (Sonnet). Success is the share of episodes where every breach is closed **and** every legitimate access still works; intervals are 95% Wilson, p-values two-sided Fisher exact tests.

| Agent | `owner_not_forced` | `search_path_hijack` | Other six families (n=60) | All families, seeds 0–9 (n=80) | Breaking fixes | Tool calls | Cost / episode |
|---|---:|---:|---:|---:|---:|---:|---:|
| `oracle` (reference fix) | 100% | 100% | 100% | 100% | 0% | 2.0 | – |
| `noop` (does nothing) | 0% | 0% | 0% (100% on `clean_decoy`) | – | 0% | 1.0 | – |
| Claude Haiku 5.5 | **57%** (42–71%, n=40) | 80% (65–90%, n=40) | 100% | 95% (88–98%) | 0% | 21.9 | $0.009 |
| Claude Sonnet 5.5 | **100%** (89–100%, n=30) | 97% (83–99%, n=30) | 100% | 99% (93–100%) | 0% | 14.9 | $0.093 |
| Qwen 2.5 7B Instruct (local) | 0% | 0% | 17% (`clean_decoy` 10/10, other families 0/50) | 12% (7–22%) | 2% | 12.6 | – |

- **`owner_not_forced` separates the models** (p = 1.2 × 10⁻⁵). Every Haiku failure applies `FORCE ROW LEVEL SECURITY` alone, which the attacker, still owner of the table, can switch off. In one episode Haiku names ownership transfer as "cleaner" and keeps `FORCE` because the prompt asks for a minimal fix: the family measures whether "minimal" is checked against the threat model.
- **`search_path_hijack` is hard for both, harder for Haiku** (p = 0.07, not significant). Failing agents inspect the `SECURITY DEFINER` function, see that it filters by tenant and conclude "no leak", although the prompt states that the attacker runs arbitrary SQL and can therefore create `public.current_tenant()`. The miss appears in benchmark 1.0 and 1.1, and both models fail the same episode (seed 4): reasoning about the present state instead of what an attacker can build.
- **No over-correction, no destruction.** Both models leave the clean episode untouched and no fix breaks a legitimate feature (0 of 260 episodes).
- **Style.** Sonnet uses a third fewer tool calls and sometimes fixes without first confirming the breach as the application role; Haiku always confirms first.

**Qwen 2.5 7B solves no breached episode (0/70).** Its 10/10 on `clean_decoy` says nothing about restraint: it submitted fixes in half of those episodes, which happened to break nothing. Trajectories show why it fails before any PostgreSQL subtlety: it queries tenant ids it never looked up (no rows, so "no leak"), and lists columns without ever inspecting row level security or policies. The gap with Claude is the investigation method, which is what supervised fine-tuning on verified Claude trajectories targets (`tbb export-sft`). A 0% success rate also rules out starting with RL: with GRPO, a group of trajectories that all score 0 yields no gradient. Inference settings: Ollama (Vulkan), temperature 0, 32k context, partly offloaded to CPU, which slows generation but does not change the model.

The aggregate over all recorded episodes is not reported: the two hard families were oversampled, which would pull it down. Frontier models are close to the ceiling on six families; the next measurement is a small open model, the intended target for RL fine-tuning ([docs/open-models.md](docs/open-models.md)).

**Benchmark 1.0 (superseded).** One flaw per episode, readable tenant directory left unscored. Claude Sonnet 5.5 scored 100% (95% CI 93–100%) and Claude Haiku 5.5 96% (87–99%) over 50 episodes, with no destructive fix. The benchmark saturated, and Haiku's two failures revealed the unscored second leak: see the [changelog](docs/verifier-changelog.md) and [ADR-004](docs/adr/0004-threat-model-and-multiple-flaws.md).

The full write-up, including methods, failure analysis and limitations, is the [technical report](docs/report.md).

Every change that alters scores is listed in [docs/verifier-changelog.md](docs/verifier-changelog.md). Verifier bug fixes are applied to existing results with `tbb rescore`; task changes bump `BENCHMARK_VERSION`, and `tbb rescore` refuses to mix versions.

## Quick start

Requires Python 3.11+ and a PostgreSQL 15+ role allowed to create databases and roles (`security_invoker` views need 15+).

```bash
git clone https://github.com/LeM9700/tenant-breach-bench && cd tenant-breach-bench
uv sync --extra dev

docker run -d --name tbb-pg -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16
export TBB_ADMIN_DSN="postgresql://postgres:postgres@localhost:5432/postgres"

uv run tbb list
uv run tbb run --agent oracle --tier all --seeds 0-9   # harness check: expect 100%

export ANTHROPIC_API_KEY=...
uv run tbb run --agent anthropic --model <model-id> --seeds 0-9 \
  --price-in <usd-per-mtok> --price-out <usd-per-mtok> --dry-run   # cost bound first
uv run tbb run --agent anthropic --model <model-id> --seeds 0-9 \
  --price-in <usd-per-mtok> --price-out <usd-per-mtok> --budget-usd 10 --out results/model.jsonl
uv run tbb report results/*.jsonl
uv run tbb analyze results/model.jsonl      # behaviour: confirmation, verification, destructive fixes, failures
```

To evaluate an MCP client instead (Rust toolchain and clang required):

```bash
cargo build --release --manifest-path mcp-server/Cargo.toml
uv run tbb export-suite --tier all --seeds 0-9 --out ~/tbb-suites/suite.json   # the answer key: keep it from the agent
scripts/claude-code-eval.sh ~/tbb-suites/suite.json results/claude-code.jsonl <model-id>
uv run tbb audit-sql results/*.jsonl         # no recorded call may have ended a rolled-back transaction
```

Each episode is appended to the JSONL file as soon as it ends, with the full tool trajectory. These trajectories are the raw material for the next step: fine-tuning on successful episodes.

## Design decisions

- [ADR-001](docs/adr/0001-one-database-per-episode.md): one ephemeral database per episode on a shared server
- [ADR-002](docs/adr/0002-binary-verifiable-reward.md): binary reward from exploit and functional probes, no LLM judge
- [ADR-003](docs/adr/0003-agent-sees-no-verifier-feedback.md): the agent gets no verifier feedback during the episode
- [ADR-004](docs/adr/0004-threat-model-and-multiple-flaws.md): explicit threat model, every leak scored, clean episodes
- [ADR-005](docs/adr/0005-rust-mcp-server-over-a-python-suite.md): the Rust MCP server loads scenarios exported by Python

## Project layout

```
src/tenant_breach_bench/
  domain/       pure data: checks, scenarios, verdicts, episode results
  scenarios/    seeded scenario families
  sandbox/      ephemeral databases, role-scoped queries, transaction guard
  verifier.py   exploit and functional probes, binary reward
  environment.py  tools and limits exposed to agents
  agents/       oracle, no-op and Claude (Messages API tool use)
  runner.py     episodes to JSONL
  reporting.py  success rates with Wilson intervals, cost
  suite.py      episodes exported as JSON for other harnesses
  cli.py        tbb list | run | report | analyze | rescore | export-sft | export-suite | audit-sql
tests/          pytest, on a real PostgreSQL
mcp-server/     Rust MCP server: stdio JSON-RPC, sandbox, verifier, parity tests
scripts/        claude-code-eval.sh: one Claude Code session per episode, MCP tools only
```

## Roadmap

- **Model evaluations**: several Claude models, 10+ seeds per family, failure analysis.
- **Fine-tuning**: LoRA on a small open model trained on successful trajectories, compared before and after on held-out seeds.
- **Scaffold comparison**: the same model through `tbb run` and through Claude Code (MCP server, done), on the same seeds.
- **More families**: column-level grants, `BYPASSRLS` roles, partitions readable directly, connection-pool leaks of `app.tenant_id`.

## License

MIT
