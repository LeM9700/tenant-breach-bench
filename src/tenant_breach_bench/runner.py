"""Run episodes and record results as JSON lines (one episode per line)."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict
from pathlib import Path

from tenant_breach_bench import BENCHMARK_VERSION
from tenant_breach_bench.agents.base import Agent
from tenant_breach_bench.domain.models import EpisodeResult, FatalAgentError
from tenant_breach_bench.environment import Episode, Limits
from tenant_breach_bench.sandbox.database import scenario_database
from tenant_breach_bench.scenarios import FAMILIES
from tenant_breach_bench.verifier import verify


def run_episode(admin_dsn: str, agent: Agent, family: str, seed: int, limits: Limits) -> EpisodeResult:
    """Play one episode end to end and score it.

    The database is created, checked for a real breach, handed to the agent,
    verified, then dropped, whatever happens in between.

    Args:
        admin_dsn: DSN allowed to create roles and databases.
        agent: The agent under evaluation.
        family: Scenario family name.
        seed: Episode seed.
        limits: Tool budget.

    Returns:
        The scored ``EpisodeResult``.
    """
    scenario = FAMILIES[family].build(seed)
    started = time.monotonic()
    with scenario_database(admin_dsn, scenario) as db:
        breach_at_start = not verify(db, scenario).exploit_blocked
        episode = Episode(db=db, scenario=scenario, limits=limits)
        error = None
        usage_in = usage_out = 0
        try:
            usage = agent.run(episode)
            usage_in, usage_out = usage.input_tokens, usage.output_tokens
        except FatalAgentError:
            raise  # billing or auth: every following episode would fail the same way
        except Exception as exc:  # noqa: BLE001 - one failed episode must not stop a run
            error = f"{type(exc).__name__}: {exc}"
        verdict = verify(db, scenario)

    return EpisodeResult(
        family=family,
        seed=seed,
        agent=agent.name,
        reward=verdict.reward,
        exploit_blocked=verdict.exploit_blocked,
        functional_ok=verdict.functional_ok,
        breach_confirmed_before_fix=breach_at_start,
        fix_attempts=episode.fix_attempts,
        steps=episode.steps,
        input_tokens=usage_in,
        output_tokens=usage_out,
        duration_s=round(time.monotonic() - started, 2),
        error=error,
        final_message=episode.summary,
        benchmark_version=BENCHMARK_VERSION,
        checks=[
            {"name": r.name, "kind": kind, "passed": r.passed, "detail": r.detail}
            for kind, results in (
                ("exploit", verdict.exploit_results),
                ("functional", verdict.functional_results),
            )
            for r in results
        ],
    )


def plan(families: Iterable[str], seeds: Iterable[int]) -> list[tuple[str, int]]:
    """All (family, seed) pairs of a run, in a stable order."""
    return [(f, s) for f in families for s in seeds]


def run_suite(
    admin_dsn: str,
    agent: Agent,
    episodes: list[tuple[str, int]],
    out: Path,
    *,
    limits: Limits | None = None,
    should_stop: Callable[[list[EpisodeResult]], bool] | None = None,
) -> Iterator[EpisodeResult]:
    """Run episodes one by one, appending each result to ``out`` as soon as it is known.

    Args:
        admin_dsn: DSN allowed to create roles and databases.
        agent: The agent under evaluation.
        episodes: (family, seed) pairs to play.
        out: JSONL file, appended to (a crash keeps finished episodes).
        limits: Tool budget per episode.
        should_stop: Called after each episode; returning True stops the run
            (used for the cost budget).

    Yields:
        Each ``EpisodeResult`` as it completes.
    """
    out.parent.mkdir(parents=True, exist_ok=True)
    done: list[EpisodeResult] = []
    for family, seed in episodes:
        result = run_episode(admin_dsn, agent, family, seed, limits or Limits())
        with out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")
        done.append(result)
        yield result
        if should_stop and should_stop(done):
            return


def load_results(path: Path) -> list[dict]:
    """Read a JSONL results file."""
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


_ROLE_PATTERNS = (
    (re.compile(r"tbb_app_[0-9a-f]{8}"), "app_role"),
    (re.compile(r"tbb_owner_[0-9a-f]{8}"), "owner_role"),
)


class VersionMismatchError(ValueError):
    """A result was produced by another benchmark version: rescoring it would compare
    trajectories against a task the agent never saw."""


def result_version(result: dict) -> str:
    """Benchmark version of a recorded episode (``1.0`` for files that predate the field)."""
    return result.get("benchmark_version") or "1.0"


def rescore(admin_dsn: str, result: dict, *, allow_version_mismatch: bool = False) -> dict:
    """Re-verify a recorded episode with the current verifier, without calling any model.

    Rescoring is valid for verifier bug fixes within one benchmark version. When
    the task itself changed (prompt, scenarios), the recorded trajectory answers
    a different task, so the default is to refuse.

    Only ``submit_fix`` steps commit state, so replaying the committed fixes on
    a fresh episode of the same seed reproduces the final database exactly.
    Role names from the original run are mapped to the new episode's roles.

    Args:
        admin_dsn: DSN allowed to create roles and databases.
        result: One recorded episode (a line of a results JSONL file).
        allow_version_mismatch: Rescore anyway, for exploratory analysis only.

    Raises:
        VersionMismatchError: If the result comes from another benchmark version.

    Returns:
        A copy of ``result`` with updated reward, flags and checks, plus
        ``original_reward`` and ``rescored: True``.
    """
    if result_version(result) != BENCHMARK_VERSION and not allow_version_mismatch:
        raise VersionMismatchError(
            f"result from benchmark {result_version(result)}, current is {BENCHMARK_VERSION}: "
            "re-run the agent instead"
        )
    scenario = FAMILIES[result["family"]].build(result["seed"])
    committed = [
        s["arguments"].get("sql", "")
        for s in result["steps"]
        if s["tool"] == "submit_fix" and s["observation"].startswith("Fix committed")
    ]
    with scenario_database(admin_dsn, scenario) as db:
        for sql in committed:
            for pattern, attr in _ROLE_PATTERNS:
                sql = pattern.sub(getattr(db, attr), sql)
            db.apply_as_owner(sql)
        verdict = verify(db, scenario)
    return {
        **result,
        "original_reward": result.get("original_reward", result["reward"]),
        "reward": verdict.reward,
        "exploit_blocked": verdict.exploit_blocked,
        "functional_ok": verdict.functional_ok,
        "checks": [
            {"name": r.name, "kind": kind, "passed": r.passed, "detail": r.detail}
            for kind, results in (
                ("exploit", verdict.exploit_results),
                ("functional", verdict.functional_results),
            )
            for r in results
        ],
        "rescored": True,
    }
