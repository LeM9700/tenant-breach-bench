# ADR-005: the Rust MCP server loads scenarios exported by Python

- **Status**: accepted
- **Date**: December 2026

## Context

The Python harness can only evaluate agents written against its `Agent` interface. Exposing the episode tools over the Model Context Protocol lets any MCP client be evaluated as it is, with its own scaffold: Claude Code, an Agent SDK app, an IDE agent. The server is written in Rust (one static binary, no Python runtime next to the agent).

Two harnesses must not drift apart: if the Rust server generated scenarios or scored them differently, its numbers would not be comparable with `tbb run`.

## Decision

- **Scenarios stay in Python.** `tbb export-suite` writes a suite file: each episode's setup SQL, probes and reference fix, plus everything the agent is shown (system prompt, tool descriptions, limits). The server loads it and never generates SQL of its own. A suite carries `suite_format` and `benchmark_version`.
- **The sandbox and the verifier are ported, not shared.** They are small (database lifecycle, role-scoped queries, two probe rules), and a port in the same process avoids a Python dependency at run time. Parity is enforced by tests rather than by construction: for every exported episode, the reference fix scores 1 and doing nothing scores 0 (1 on `clean_decoy`), the same escapes are refused, the same budget and fix limits apply. CI runs them against PostgreSQL.
- **The transaction guard uses the same parser in both languages** (libpg_query: `pglast` and the `pg_query` crate), so the rule that keeps rolled-back tools rolled back is the same code underneath.
- **The client never chooses or identifies an episode.** `start_episode` takes no argument and returns the next task; the family, seed and verdict never reach the agent (ADR-003). Verdicts go to a results file in the Python format, so `tbb report`, `tbb analyze` and `tbb audit-sql` read them unchanged.
- **The suite is the answer key.** It must be kept out of the agent's reach: `scripts/claude-code-eval.sh` removes every built-in tool of Claude Code and runs it in an empty directory.

## Consequences

- Positive: any MCP client can be scored on the same episodes as `tbb run`, and their results are summarised by the same commands.
- Positive: porting the sandbox forced a line-by-line reading of its semantics, which found that rolled-back tools could commit (see the changelog, 2026-12-10).
- Negative: two implementations of the sandbox and verifier to keep in step; a change to either must come with a parity test.
- Negative: observations are not byte-identical: values are printed in PostgreSQL's text format (`t`, `2026-01-01 00:00:00+00`) where Python prints its own types (`True`, `2026-01-01 00:00:00+00:00`). Layout, row counts, truncation and error messages match, and scoring does not depend on value formatting.
- Negative: a different scaffold is a different agent. Claude Code with this server measures Claude Code, not the model alone, and its scores are not directly comparable with `tbb run --agent anthropic`, which uses a minimal loop.
