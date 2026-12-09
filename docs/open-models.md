# Running an open model locally

`tbb run --agent openai-compat` drives any server that exposes the OpenAI chat-completions API with tool calling: Ollama, vLLM, llama.cpp server. Same prompt, tools, limits and verifier as the Claude runs, so scores are comparable.

## Ollama on an AMD GPU (ROCm)

```bash
# RDNA2 cards outside the official ROCm list (for example RX 6600, gfx1032)
# run with the gfx1030 kernels:
HSA_OVERRIDE_GFX_VERSION=10.3.0 OLLAMA_CONTEXT_LENGTH=32768 ollama serve

ollama pull qwen2.5:7b-instruct          # ~4.7 GB, fits in 8 GB of VRAM
```

Episodes are long multi-turn conversations: with the default context window (2k–4k tokens) the model silently loses the task prompt after a few tool calls. Set the context to at least 16k, 32k if memory allows.

```bash
uv run tbb run --agent openai-compat --model qwen2.5:7b-instruct \
  --tier all --seeds 0-9 --out results/qwen2.5-7b.jsonl
uv run tbb analyze results/qwen2.5-7b.jsonl
```

Options: `--base-url` (default `http://localhost:11434/v1`, or `TBB_OPENAI_BASE_URL`), `--temperature` (default 0 for reproducible baselines; use > 0 to sample several trajectories per episode for RL). A bearer token, if the server needs one, is read from `TBB_OPENAI_API_KEY`.

## What differs from Claude

- Small models sometimes emit malformed tool arguments (truncated JSON). The agent returns an error observation to the model and logs a `harness` event instead of crashing; `tbb analyze` shows these events for failed episodes.
- Token counts come from the server's `usage` field; local runs have no API cost, so omit `--price-in/--price-out`.
- Generation is slow on a consumer GPU: expect minutes per episode, not seconds. Start with one family and a few seeds.
