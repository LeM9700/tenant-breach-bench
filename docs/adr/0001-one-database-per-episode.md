# ADR-001: one ephemeral database per episode on a shared server

- **Status**: accepted
- **Date**: December 2026

## Context

Every episode must start from a clean, known state: the agent commits real DDL, so state cannot leak from one episode to the next. Episodes should also be cheap enough to run hundreds of times, and runnable in CI.

## Options

| Option | Isolation | Cost per episode | Notes |
|---|---|---|---|
| One container per episode | Full | Seconds to start, needs Docker everywhere | Heavy for CI and for large runs |
| One schema per episode in a shared database | Partial | Milliseconds | Roles and database-level settings would be shared: some flaws (for example `CREATE` on `public`) cannot be isolated |
| **One database per episode on a shared server** | Strong | ~100 ms | **Chosen** |

## Decision

Each episode creates its own database plus its own owner and application roles, named with a random episode id (`tbb_<id>`, `tbb_owner_<id>`, `tbb_app_<id>`). PostgreSQL roles are cluster-wide, so the suffix lets several episodes share a server. The database and roles are dropped in a `finally` block, including when the agent crashes.

Both roles are created `NOSUPERUSER NOBYPASSRLS`, and `CONNECT` on the episode database is revoked from `PUBLIC`.

## Consequences

- Positive: a full episode costs about 100 ms of setup, the test suite runs 75 tests on a real PostgreSQL in about 15 seconds, and CI needs only a PostgreSQL service.
- Negative: the harness needs a role with `CREATEDB` and `CREATEROLE`. Never point it at a production server.
- Negative: cluster-wide settings (`ALTER SYSTEM`, server configuration) are shared. No current family needs them; a family that does would require container isolation.
