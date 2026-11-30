"""Tests for backend/providers/usage.py — the usage-accounting contextvar collector.

Exercises the collector in isolation (record_usage/collect_usage/summarize_usage/
build_run_usage) rather than through a live provider call, since the four real
providers are covered by their own call-shape tests; this file is about the
accounting math itself.
"""

from backend.models.usage import ModelUsage, StepRun, UsageRecord
from backend.providers.usage import (
    GENERATE_STEPS,
    as_token_count,
    build_run_usage,
    collect_usage,
    merge_extra_usage,
    merge_run_usage,
    record_usage,
    summarize_usage,
)


def test_as_token_count_coerces_missing_and_non_numeric_to_zero():
    assert as_token_count(None) == 0
    assert as_token_count("not a number") == 0
    assert as_token_count(True) == 0  # bool is an int subclass — must not leak through as 1
    assert as_token_count(42) == 42
    assert as_token_count(3.7) == 3
    assert as_token_count(-5) == 0  # negative counts never come from a real API; clamp defensively


def test_record_usage_outside_any_scope_is_a_noop():
    # No collect_usage() open — must not raise, must not leak into a later scope.
    record_usage(UsageRecord(provider="anthropic", model="claude-sonnet-5", input_tokens=10))
    with collect_usage() as records:
        pass
    assert records == []


def test_collect_usage_scopes_to_the_with_block():
    with collect_usage() as records:
        record_usage(UsageRecord(provider="anthropic", model="claude-sonnet-5", input_tokens=10))
        record_usage(UsageRecord(provider="anthropic", model="claude-sonnet-5", output_tokens=5))
    assert len(records) == 2

    # A second, later scope starts empty — no leakage from the first.
    with collect_usage() as records2:
        pass
    assert records2 == []


def test_collect_usage_records_survive_a_raised_exception():
    # A provider auto-bump retry that ultimately raises ProviderError still
    # billed every attempt — those records must not be lost.
    records_seen = None
    try:
        with collect_usage() as records:
            record_usage(UsageRecord(provider="openai", model="gpt-4.1-mini", input_tokens=7))
            records_seen = records
            raise ValueError("simulated provider failure")
    except ValueError:
        pass
    assert records_seen is not None
    assert len(records_seen) == 1


def test_summarize_usage_sums_per_provider_model_pair():
    records = [
        UsageRecord(
            provider="anthropic", model="claude-sonnet-5", input_tokens=100, output_tokens=20
        ),
        UsageRecord(
            provider="anthropic", model="claude-sonnet-5", input_tokens=50, output_tokens=10
        ),
        UsageRecord(
            provider="anthropic", model="claude-haiku-4-5", input_tokens=30, output_tokens=5
        ),
    ]
    totals = summarize_usage(records)
    by_model = {m.model: m for m in totals}

    assert by_model["claude-sonnet-5"].calls == 2
    assert by_model["claude-sonnet-5"].input_tokens == 150
    assert by_model["claude-sonnet-5"].output_tokens == 30
    assert by_model["claude-sonnet-5"].total_tokens == 180

    assert by_model["claude-haiku-4-5"].calls == 1
    assert by_model["claude-haiku-4-5"].total_tokens == 35


def test_summarize_usage_preserves_first_seen_order():
    records = [
        UsageRecord(provider="a", model="m2", input_tokens=1),
        UsageRecord(provider="a", model="m1", input_tokens=1),
        UsageRecord(provider="a", model="m2", input_tokens=1),
    ]
    totals = summarize_usage(records)
    assert [m.model for m in totals] == ["m2", "m1"]


def test_summarize_usage_accepts_already_summed_model_usage_rows():
    # Step totals (ModelUsage) rolling up into a run total — calls must add,
    # not reset to 1 per row.
    rows = [
        ModelUsage(provider="anthropic", model="claude-sonnet-5", calls=3, input_tokens=90),
        ModelUsage(provider="anthropic", model="claude-sonnet-5", calls=2, input_tokens=60),
    ]
    totals = summarize_usage(rows)
    assert len(totals) == 1
    assert totals[0].calls == 5
    assert totals[0].input_tokens == 150


def test_build_run_usage_with_no_fast_model_omits_share():
    steps = [
        StepRun(
            step="summarize",
            iteration=0,
            status="completed",
            provider="anthropic",
            model="claude-sonnet-5",
            duration_ms=100,
            input_hash="a",
            output_hash="b",
            usage=[
                ModelUsage(
                    provider="anthropic",
                    model="claude-sonnet-5",
                    calls=1,
                    input_tokens=100,
                    output_tokens=50,
                    total_tokens=150,
                )
            ],
        )
    ]
    run_usage = build_run_usage(steps, fast_model=None)
    assert run_usage.total_tokens == 150
    assert run_usage.fast_model is None
    assert run_usage.fast_model_share is None
    assert run_usage.fast_model_tokens == 0


def test_build_run_usage_computes_fast_model_share():
    steps = [
        StepRun(
            step="extract_assets",
            iteration=0,
            status="completed",
            provider="anthropic",
            model="claude-haiku-4-5",
            duration_ms=50,
            input_hash="a",
            output_hash="b",
            usage=[
                ModelUsage(
                    provider="anthropic",
                    model="claude-haiku-4-5",
                    calls=1,
                    input_tokens=80,
                    total_tokens=80,
                )
            ],
        ),
        StepRun(
            step="generate_threats",
            iteration=1,
            status="completed",
            provider="anthropic",
            model="claude-sonnet-5",
            duration_ms=200,
            input_hash="c",
            output_hash="d",
            usage=[
                ModelUsage(
                    provider="anthropic",
                    model="claude-sonnet-5",
                    calls=1,
                    input_tokens=120,
                    total_tokens=120,
                )
            ],
        ),
    ]
    run_usage = build_run_usage(steps, fast_model="claude-haiku-4-5")
    assert run_usage.total_tokens == 200
    assert run_usage.fast_model == "claude-haiku-4-5"
    assert run_usage.fast_model_tokens == 80
    assert run_usage.fast_model_share == 0.4


def test_build_run_usage_zero_total_tokens_gives_none_share_not_zero_division():
    # A step that failed before any response produced an empty usage list —
    # total_tokens is 0, and 0/0 must not raise or silently report 0.0.
    steps = [
        StepRun(
            step="summarize",
            iteration=0,
            status="failed",
            provider="anthropic",
            model="claude-sonnet-5",
            duration_ms=10,
            input_hash="a",
            output_hash="",
            usage=[],
        )
    ]
    run_usage = build_run_usage(steps, fast_model="claude-haiku-4-5")
    assert run_usage.total_tokens == 0
    assert run_usage.fast_model_share is None


# ---------------------------------------------------------------------------
# merge_run_usage (E3): a run keeps the Generate usage added since the last run
# ---------------------------------------------------------------------------

_MAIN = "claude-sonnet-5"
_FAST = "claude-haiku-4-5"


def _step(name: str, model: str, tokens: int, duration_ms: int = 10) -> StepRun:
    return StepRun(
        step=name,
        iteration=0,
        status="completed",
        provider="anthropic",
        model=model,
        duration_ms=duration_ms,
        input_hash=name,
        output_hash="out",
        usage=[
            ModelUsage(
                provider="anthropic", model=model, calls=1, input_tokens=tokens, total_tokens=tokens
            )
        ],
    )


def _previous_summary() -> dict:
    """The last run's summary after one attack tree and one refused test-case Generate."""
    summary = build_run_usage(
        [
            _step("extract_assets", _FAST, 100),
            _step("generate_threats", _MAIN, 900),
            _step("generate_attack_tree", _FAST, 50),
            _step("generate_test_cases", _MAIN, 30),
        ],
        fast_model=_FAST,
    )
    summary.refusal_count = 3  # 2 from the run, 1 from Generate
    summary.generate_refusal_count = 1
    summary.stopped_reason = "max_iterations"
    return summary.model_dump()


def _new_run() -> dict:
    run = build_run_usage(
        [_step("extract_assets", _FAST, 200), _step("generate_threats", _MAIN, 800)],
        fast_model=_FAST,
    )
    run.refusal_count = 1
    run.stopped_reason = "gap_satisfied"
    run.effort = "high"
    return run.model_dump()


def test_generate_steps_match_the_pipeline_step_names():
    from backend.pipeline.runner import PipelineStep

    assert {
        PipelineStep.GENERATE_ATTACK_TREE.value,
        PipelineStep.GENERATE_TEST_CASES.value,
    } == GENERATE_STEPS


def test_merge_run_usage_keeps_generate_steps_and_replaces_the_old_run():
    merged = merge_run_usage(_previous_summary(), _new_run())

    assert [s["step"] for s in merged["steps"]] == [
        "extract_assets",
        "generate_threats",
        "generate_attack_tree",
        "generate_test_cases",
    ]
    assert merged["total_tokens"] == 200 + 800 + 50 + 30
    by_model = {m["model"]: m for m in merged["by_model"]}
    assert by_model[_FAST]["total_tokens"] == 250
    assert by_model[_FAST]["calls"] == 2
    assert by_model[_MAIN]["total_tokens"] == 830
    assert merged["fast_model"] == _FAST
    assert merged["fast_model_tokens"] == 250
    assert merged["fast_model_share"] == round(250 / 1080, 4)
    # The run's refusal plus the carried Generate refusal; the old run's 2 are gone.
    assert merged["refusal_count"] == 2
    assert merged["generate_refusal_count"] == 1
    assert merged["stopped_reason"] == "gap_satisfied"
    assert merged["effort"] == "high"


def test_merge_run_usage_is_idempotent_for_a_replayed_run():
    run = _new_run()
    once = merge_run_usage(_previous_summary(), run)
    assert merge_run_usage(once, run) == once


def test_merge_run_usage_does_not_double_a_runs_own_generate_steps():
    """A CLI --enrich run holds Generate steps itself; merging it twice must not add them again."""
    run = build_run_usage(
        [_step("generate_threats", _MAIN, 800), _step("generate_attack_tree", _FAST, 40)],
        fast_model=_FAST,
    ).model_dump()
    once = merge_run_usage(None, run)
    assert merge_run_usage(once, run) == run


def test_merge_run_usage_without_a_previous_summary_is_the_run():
    run = _new_run()
    assert merge_run_usage(None, run) == run


def test_merge_run_usage_with_nothing_to_carry_is_the_run():
    previous = build_run_usage([_step("generate_threats", _MAIN, 900)]).model_dump()
    run = _new_run()
    assert merge_run_usage(previous, run) == run


def test_merge_run_usage_drops_a_previous_summary_that_does_not_parse():
    run = _new_run()
    assert merge_run_usage({"steps": [{"step": "generate_attack_tree"}]}, run) == run


def test_merge_run_usage_without_a_fast_model_reports_no_share():
    previous = build_run_usage([_step("generate_attack_tree", _FAST, 50)]).model_dump()
    run = build_run_usage([_step("generate_threats", _MAIN, 800)]).model_dump()

    merged = merge_run_usage(previous, run)

    assert merged["total_tokens"] == 850
    assert merged["fast_model"] is None
    assert merged["fast_model_share"] is None


def test_merge_extra_usage_keeps_the_generate_refusal_count():
    merged = merge_extra_usage(_previous_summary(), [_step("generate_attack_tree", _FAST, 5)])
    assert merged["generate_refusal_count"] == 1
