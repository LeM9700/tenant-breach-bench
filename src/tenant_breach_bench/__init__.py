"""tenant-breach-bench: can an LLM agent find and fix multi-tenant isolation flaws in PostgreSQL?"""

__version__ = "0.2.0"

#: Version of the benchmark itself (scenarios, prompt, verifier). Scores are only comparable
#: between results of the same version; ``tbb rescore`` refuses to mix them.
#: 1.0: five families, one flaw each. 1.1: scored tenant-directory flaw, explicit threat model,
#: hard tier.
BENCHMARK_VERSION = "1.1"
