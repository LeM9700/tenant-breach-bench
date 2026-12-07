# tenant-breach-bench

[![CI](https://github.com/LeM9700/tenant-breach-bench/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeM9700/tenant-breach-bench/actions/workflows/ci.yml)

**Can an LLM agent find and fix multi-tenant isolation flaws in a real PostgreSQL database, without breaking the application?**

tenant-breach-bench is a benchmark and an RL-ready environment. Each episode spins up a throwaway PostgreSQL database for a multi-tenant SaaS, with one realistic isolation flaw injected. The agent investigates with SQL tools, confirms the breach as the application role, and commits a fix. A verifier then decides, with no LLM judge, whether the breach is closed **and** legitimate access still works.

## Why this benchmark

Multi-tenant SaaS products commonly isolate tenants with PostgreSQL row level security. The failure modes are subtle and well documented in practice: a policy that exists but was never enabled, a "reporting" policy that ORs isolation away, a view or `SECURITY DEFINER` function that silently runs with the owner's rights. They are exactly the kind of flaw an agent reviewing a codebase or a database should catch.

The benchmark is built around three properties:

- **Verifiable reward.** Success is checked by running exploit queries and legitimate queries as the application role. Binary reward, no partial credit, no model grading another model.
- **Fixes must not break the product.** Dropping the table, revoking every privilege, deleting the victim's data or locking out the application role all block the exploit, and all score **0**. The test suite enforces it for every family.
- **No memorisation.** Every episode is generated from a seed: table names, tenant ids, row ids, policy names and secrets vary. Same seed, same episode.

## Scenario families

| Family | Injected flaw |
|---|---|
| `rls_disabled` | RLS never enabled on a tenant table, sometimes despite a policy being defined |
| `permissive_policy` | An extra permissive policy ("reporting", "support"…) defeats tenant isolation |
| `security_definer` | A `SECURITY DEFINER` lookup function returns any row without a tenant check |
| `view_bypass` | A view owned by the table owner bypasses RLS and leaks API tokens of every tenant |
| `search_path_hijack` | A `SECURITY DEFINER` function resolves a helper through the caller's `search_path`, which the attacker can shadow |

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

## Results

Control agents on all five families, seeds 0–9 (50 episodes each):

| Agent | Success | What it shows |
|---|---:|---|
| `oracle` (applies the reference fix) | 100% | Every scenario is solvable and the verifier accepts a correct fix |
| `noop` (does nothing) | 0% | Every scenario starts with a real, reproducible breach |

Model results will be added here with confidence intervals, breaking-fix rates and cost per episode.

Verifier corrections that change scores are listed in [docs/verifier-changelog.md](docs/verifier-changelog.md), and older results are re-verified with `tbb rescore`.

## Quick start

Requires Python 3.11+ and a PostgreSQL 15+ role allowed to create databases and roles (`security_invoker` views need 15+).

```bash
git clone https://github.com/LeM9700/tenant-breach-bench && cd tenant-breach-bench
uv sync --extra dev

docker run -d --name tbb-pg -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16
export TBB_ADMIN_DSN="postgresql://postgres:postgres@localhost:5432/postgres"

uv run tbb list
uv run tbb run --agent oracle --seeds 0-9          # harness check: expect 100%

export ANTHROPIC_API_KEY=...
uv run tbb run --agent anthropic --model <model-id> --seeds 0-9 \
  --price-in <usd-per-mtok> --price-out <usd-per-mtok> --dry-run   # cost bound first
uv run tbb run --agent anthropic --model <model-id> --seeds 0-9 \
  --price-in <usd-per-mtok> --price-out <usd-per-mtok> --budget-usd 10 --out results/model.jsonl
uv run tbb report results/*.jsonl
uv run tbb analyze results/model.jsonl      # behaviour: confirmation, verification, destructive fixes, failures
```

Each episode is appended to the JSONL file as soon as it ends, with the full tool trajectory. These trajectories are the raw material for the next step: fine-tuning on successful episodes.

## Design decisions

- [ADR-001](docs/adr/0001-one-database-per-episode.md): one ephemeral database per episode on a shared server
- [ADR-002](docs/adr/0002-binary-verifiable-reward.md): binary reward from exploit and functional probes, no LLM judge
- [ADR-003](docs/adr/0003-agent-sees-no-verifier-feedback.md): the agent gets no verifier feedback during the episode

## Project layout

```
src/tenant_breach_bench/
  domain/       pure data: checks, scenarios, verdicts, episode results
  scenarios/    seeded scenario families
  sandbox/      ephemeral databases and role-scoped queries
  verifier.py   exploit and functional probes, binary reward
  environment.py  tools and limits exposed to agents
  agents/       oracle, no-op and Claude (Messages API tool use)
  runner.py     episodes to JSONL
  reporting.py  success rates with Wilson intervals, cost
  cli.py        tbb list | run | report
tests/          95 tests on a real PostgreSQL
```

## Roadmap

- **Model evaluations**: several Claude models, 10+ seeds per family, failure analysis.
- **Fine-tuning**: LoRA on a small open model trained on successful trajectories, compared before and after on held-out seeds.
- **V2 in Rust**: an MCP server exposing the same tools, so any MCP-capable agent can be evaluated.
- **More families**: column-level grants, `BYPASSRLS` roles, `FORCE ROW LEVEL SECURITY` and table owners, policies on `INSERT` / `UPDATE` only.

## License

MIT
