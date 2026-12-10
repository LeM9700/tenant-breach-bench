# MCP server (Rust)

`mcp-server/` is a Model Context Protocol server that serves tenant-breach-bench episodes to any MCP client, so an agent can be evaluated with its own scaffold. It loads a suite exported by the Python package and reproduces the harness: same sandbox, tools, limits, observations and verifier ([ADR-005](adr/0005-rust-mcp-server-over-a-python-suite.md)).

## Build and export a suite

```bash
cargo build --release --manifest-path mcp-server/Cargo.toml   # builds libpg_query too: needs a C compiler and clang
uv run tbb export-suite --tier all --seeds 0-9 --out ~/tbb-suites/suite.json
```

The suite holds the probes and the reference fixes. Keep it outside any directory the agent can read.

## Tools

| Tool | Notes |
|---|---|
| `start_episode` | No argument. Creates the next episode's database and returns its task. One episode at a time. |
| `inspect_as_owner`, `query_as_app`, `submit_fix`, `finish` | Descriptions, limits (30 calls, 3 fixes, 50 rows, 4,000 characters) and observations as in the Python harness. |

`finish` answers `Episode finished.`; the verdict is never returned to the agent. When an episode ends (`finish`, budget exhausted, or the client disconnecting), the server verifies it, drops its database, prints one line to stderr and appends a record to `--out` in the Python results format.

## Evaluate Claude Code

```bash
export TBB_ADMIN_DSN="postgresql://postgres:postgres@localhost:5432/postgres"
scripts/claude-code-eval.sh ~/tbb-suites/suite.json results/claude-code.jsonl <model-id>
uv run tbb report results/claude-code.jsonl
uv run tbb analyze results/claude-code.jsonl
```

The script starts one `claude -p` session per episode (`--episode K`), from an empty temporary directory, with `--tools ""` (no built-in tool: no file access, no shell), `--strict-mcp-config` (only this server) and `--allowedTools "mcp__tbb"`. The DSN reaches the server through the environment and is never written to disk. An episode the client never started is missing from the results: check `n` per family in `tbb report`.

## Use it interactively

To try it in Claude Code, add a server to a `.mcp.json` **in a directory that does not contain the suite**:

```json
{
  "mcpServers": {
    "tbb": {
      "command": "/absolute/path/to/tenant-breach-bench/mcp-server/target/release/tbb-mcp",
      "args": ["--suite", "/absolute/path/outside/the/project/suite.json", "--out", "/absolute/path/results/interactive.jsonl"],
      "env": {"TBB_ADMIN_DSN": "${TBB_ADMIN_DSN}"}
    }
  }
}
```

An interactive session keeps its file and shell tools: it measures nothing unless they are removed, as the script does.

## Tests

```bash
cd mcp-server
cargo test                                    # protocol, guard, formatting
TBB_ADMIN_DSN=... TBB_SUITE=/path/suite.json cargo test   # + parity against PostgreSQL
```

The parity tests run every episode of the suite twice (reference fix: reward 1; no action: reward 0, or 1 on `clean_decoy`), replay the transaction escapes, check budget and fix limits, and drive a full MCP session (initialize, tools/list, two episodes, results file). CI runs them on PostgreSQL 16 with seeds 0–4 of every family.
