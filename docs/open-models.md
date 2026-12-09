# Running an open model locally

`tbb run --agent openai-compat` drives any server that exposes the OpenAI chat-completions API with tool calling: Ollama, vLLM, llama.cpp server. Same prompt, tools, limits and verifier as the Claude runs, so scores are comparable.

## Ollama on an AMD GPU (ROCm)

```bash
# RDNA2 cards outside the official ROCm list (for example RX 6600, gfx1032)
# run with the gfx1030 kernels:
HSA_OVERRIDE_GFX_VERSION=10.3.0 OLLAMA_CONTEXT_LENGTH=16384 ollama serve

ollama pull qwen2.5:7b-instruct          # ~4.7 GB, fits in 8 GB of VRAM
```

Episodes are long multi-turn conversations: with the default context window (2k–4k tokens) the model silently loses the task prompt after a few tool calls. 16k is enough: the longest Claude episodes reach about 6–8k tokens in a single call (the `Tokens` column of `tbb report` sums all calls). On an 8 GB card, 32k pushes the KV cache over the limit and Ollama offloads part of the model to the CPU (`ollama ps` shows `CPU/GPU`), which makes each episode two to three times slower. With the Vulkan build of Ollama, `OLLAMA_VULKAN=1` replaces the ROCm override.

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

## From evaluation to training data

```bash
uv run tbb export-sft results/haiku-5-5.jsonl results/sonnet-5-5.jsonl \
  --exclude-seeds 100-119 --out data/sft/train.jsonl
```

Writes one chat conversation per **verified successful** episode (reward 1, no error, current benchmark version), in the OpenAI `messages` format with tool calls, ready for TRL's `SFTTrainer`. Seeds passed to `--exclude-seeds` are never exported: keep them for evaluating the fine-tuned model, and measure the base model on the same seeds.
