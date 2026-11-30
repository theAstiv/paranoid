"""Token-usage capture for LLM calls, without changing the provider protocol.

Providers call ``record_usage()`` after every API response — including the
extra attempts of an auto-bump retry, which are billed like any other call.
The pipeline runner opens a ``collect_usage()`` scope around each step and
reads what was recorded. Outside any scope, recording is a no-op, so
providers used directly (pre-flight checks, health checks) are unaffected.

A contextvar holding a *mutable* list carries the scope: recording happens in
the provider's async method (after the executor call returns, not inside the
worker thread), and a task created inside the scope copies the context but
still appends to the same list.
"""

import logging
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from pydantic import ValidationError

from backend.models.usage import CoverageGuardReport, ModelUsage, RunUsage, StepRun, UsageRecord


logger = logging.getLogger(__name__)

_collector: ContextVar[list[UsageRecord] | None] = ContextVar("llm_usage_collector", default=None)

# PipelineStep values of the per-threat Generate calls, as strings: the runner
# imports this module, so importing its enum here would be circular.
# tests/test_providers_usage.py checks they match.
GENERATE_STEPS = frozenset({"generate_attack_tree", "generate_test_cases"})


def as_token_count(value: object) -> int:
    """Coerce a provider-reported count to an int; anything missing or non-numeric is 0."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(value, 0)
    if isinstance(value, float):
        return max(int(value), 0)
    return 0


def record_usage(record: UsageRecord) -> None:
    """Add one API response's usage to the innermost open scope, if any."""
    records = _collector.get()
    if records is not None:
        records.append(record)


@contextmanager
def collect_usage() -> Iterator[list[UsageRecord]]:
    """Collect every ``record_usage()`` made inside the block into the yielded list.

    Must not span a ``yield`` of an async generator: the contextvar is set and
    reset in the caller's context, so open the scope around a single await.
    """
    records: list[UsageRecord] = []
    token = _collector.set(records)
    try:
        yield records
    finally:
        _collector.reset(token)


def summarize_usage(records: Iterable[UsageRecord | ModelUsage]) -> list[ModelUsage]:
    """Sum usage per (provider, model), in first-seen order.

    Accepts raw per-call records or already-summed ``ModelUsage`` rows (a
    record counts as one call), so step totals roll up into run totals.
    """
    totals: dict[tuple[str, str], ModelUsage] = {}
    for item in records:
        key = (item.provider, item.model)
        row = totals.setdefault(key, ModelUsage(provider=item.provider, model=item.model))
        row.calls += item.calls if isinstance(item, ModelUsage) else 1
        row.input_tokens += item.input_tokens
        row.output_tokens += item.output_tokens
        row.cache_read_tokens += item.cache_read_tokens
        row.cache_write_tokens += item.cache_write_tokens
        row.total_tokens = (
            row.input_tokens + row.output_tokens + row.cache_read_tokens + row.cache_write_tokens
        )
    return list(totals.values())


def build_run_usage(steps: list[StepRun], fast_model: str | None = None) -> RunUsage:
    """Roll per-step usage up into a run report.

    Args:
        steps: Every step run so far, in execution order (failed ones included —
            their calls were made and billed).
        fast_model: The fast model's identifier, or None when the run had no
            fast model distinct from the main one.
    """
    by_model = summarize_usage(u for step in steps for u in step.usage)
    total = sum(m.total_tokens for m in by_model)
    if fast_model is None:
        return RunUsage(steps=steps, by_model=by_model, total_tokens=total)
    fast_tokens = sum(m.total_tokens for m in by_model if m.model == fast_model)
    return RunUsage(
        steps=steps,
        by_model=by_model,
        total_tokens=total,
        fast_model=fast_model,
        fast_model_tokens=fast_tokens,
        fast_model_share=round(fast_tokens / total, 4) if total else None,
    )


def merge_extra_usage(
    run_usage: dict | None,
    extra_steps: list[StepRun],
    extra_refusals: int = 0,
    fast_disabled: bool = False,
    *,
    prepend: bool = False,
) -> dict | None:
    """Fold calls made outside the pipeline into a run's usage summary.

    Used by the CLI for the pre-flight gap check (before the pipeline, so
    ``prepend``) and ``--enrich`` (after it, on a separate PipelineRunner),
    and by the web attack-tree / test-case routes (BB-78).
    ``run_usage`` is the COMPLETE event's serialized ``RunUsage`` dict (or None
    if the run never reached completion). Rebuilding via ``build_run_usage()``
    recomputes ``by_model``/``total_tokens``/``fast_model_share`` so they
    account for every call the run actually made, not just the pipeline's own
    steps; ``build_run_usage()`` doesn't set ``fast_routing_disabled`` or the
    refusal count, so they're carried over (OR'd / summed) explicitly. A no-op
    when there's nothing to add, or no completed run to attach it to.
    """
    if run_usage is None or not (extra_steps or extra_refusals or fast_disabled):
        return run_usage
    pipeline_steps = [StepRun(**s) for s in run_usage["steps"]]
    rebuilt = build_run_usage(
        [*extra_steps, *pipeline_steps] if prepend else [*pipeline_steps, *extra_steps],
        fast_model=run_usage.get("fast_model"),
    )
    # Fields build_run_usage() doesn't compute must survive the rebuild.
    rebuilt.fast_routing_disabled = run_usage.get("fast_routing_disabled", False) or fast_disabled
    rebuilt.refusal_count = run_usage.get("refusal_count", 0) + extra_refusals
    rebuilt.generate_refusal_count = run_usage.get("generate_refusal_count", 0)
    rebuilt.effort = run_usage.get("effort")
    rebuilt.stopped_reason = run_usage.get("stopped_reason")
    guard = run_usage.get("coverage_guard")
    rebuilt.coverage_guard = CoverageGuardReport(**guard) if guard else None
    return rebuilt.model_dump()


def merge_run_usage(previous: dict | None, run_usage: dict) -> dict:
    """A model's new usage_summary when a run (or an extraction) completes.

    The summary is the latest run's report plus every attack-tree / test-case
    Generate call made on the model (GENERATE_STEPS). A run used to replace
    it, losing those calls. The previous run's own steps are replaced: they
    stay in that run's version snapshot and its pipeline_runs rows.

    - steps: the run's steps, then the previous summary's Generate steps. A
      Generate step already in the run's list isn't added again.
    - by_model, total_tokens: recomputed over those steps (build_run_usage).
    - fast_model_share: the run's fast model's tokens over the total, Generate
      steps included; None when the run had no distinct fast model.
    - refusal_count: the run's, plus the previous summary's
      generate_refusal_count, which is carried as is.
    - fast_routing_disabled, effort, stopped_reason, coverage_guard: the run's.

    Idempotent: merging the same run into the result again gives the same
    result. A previous summary that doesn't parse is logged and dropped.
    """
    if not isinstance(previous, dict):
        return run_usage
    try:
        run = RunUsage.model_validate(run_usage)
        carried = [
            step
            for step in (StepRun.model_validate(s) for s in previous.get("steps") or [])
            if step.step in GENERATE_STEPS and step not in run.steps
        ]
        carried_refusals = int(previous.get("generate_refusal_count") or 0)
    except (ValidationError, TypeError, ValueError, AttributeError):
        logger.warning("Previous usage_summary doesn't parse; replacing it", exc_info=True)
        return run_usage
    if not carried and not carried_refusals:
        return run_usage
    rebuilt = build_run_usage([*run.steps, *carried], fast_model=run.fast_model)
    rebuilt.fast_routing_disabled = run.fast_routing_disabled
    rebuilt.refusal_count = run.refusal_count + carried_refusals
    rebuilt.generate_refusal_count = carried_refusals
    rebuilt.effort = run.effort
    rebuilt.stopped_reason = run.stopped_reason
    rebuilt.coverage_guard = run.coverage_guard
    return rebuilt.model_dump()
