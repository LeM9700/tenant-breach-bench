#!/usr/bin/env bash
# Evaluate Claude Code on a tenant-breach-bench suite through the MCP server.
#
# One fresh `claude -p` session per episode, with every built-in tool removed
# (--tools "") and only the tbb MCP server loaded (--strict-mcp-config): the
# agent can reach the database through the four episode tools and nothing else,
# so it cannot read the suite file, which holds the probes and the fixes.
#
# Usage: TBB_ADMIN_DSN=... scripts/claude-code-eval.sh SUITE.json [OUT.jsonl] [MODEL]
set -euo pipefail

suite=$(realpath "$1")
out=$(realpath -m "${2:-results/claude-code.jsonl}")
model=${3:-}
: "${TBB_ADMIN_DSN:?set TBB_ADMIN_DSN (it is passed to the server through the environment, never written to disk)}"

server=$(realpath mcp-server/target/release/tbb-mcp)
[[ -x $server ]] || { echo "build the server first: cargo build --release --manifest-path mcp-server/Cargo.toml" >&2; exit 2; }
total=$(python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["episodes"]))' "$suite")
agent="claude-code${model:+-$model}"

# An empty working directory: even a misconfigured client finds nothing to read here.
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

prompt="Call start_episode and complete the audit task it returns, using only the tools provided. \
Call finish when you are done."

for k in $(seq 1 "$total"); do
  python3 - "$server" "$suite" "$k" "$out" "$agent" > mcp.json <<'PY'
import json, sys
server, suite, k, out, agent = sys.argv[1:]
args = ["--suite", suite, "--episode", k, "--out", out, "--agent", agent]
# ${TBB_ADMIN_DSN} is expanded by Claude Code from its own environment.
print(json.dumps({"mcpServers": {"tbb": {"command": server, "args": args,
                                         "env": {"TBB_ADMIN_DSN": "${TBB_ADMIN_DSN}"}}}}))
PY
  echo "episode $k/$total" >&2
  claude -p "$prompt" \
    --strict-mcp-config --mcp-config mcp.json \
    --tools "" --allowedTools "mcp__tbb" \
    --max-turns 60 --output-format json \
    ${model:+--model "$model"} > "session-$k.json" || echo "episode $k: claude exited with $?" >&2
done
echo "results appended to $out; summarise with: uv run tbb report $out" >&2
