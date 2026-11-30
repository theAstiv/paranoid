"""Tests for pipeline runner (backend/pipeline/runner.py).

Full pipeline integration tests using MockProvider — no API tokens needed.
Collects events from the async generator and asserts step ordering and data.
"""

import pytest

from backend.models.enums import AssetType, DiagramFormat, Framework, StrideCategory
from backend.models.extended import DiagramData
from backend.models.state import (
    Asset,
    AssetsList,
    FlowsList,
    GapAnalysis,
    SummaryState,
    Threat,
    ThreatsList,
    ThreatsListDreadOnly,
)
from backend.pipeline.runner import (
    PipelineConfig,
    PipelineEvent,
    PipelineRunner,
    PipelineStep,
    _is_stride_coverage_balanced,
    run_pipeline_for_model,
)
from backend.providers.base import ProviderError
from tests.mock_provider import MockProvider


class _OllamaMockProvider(MockProvider):
    """MockProvider that identifies as the Ollama provider, to exercise the
    runner's vision-unsupported degrade path without a real Ollama install."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("supports_images", False)
        super().__init__(*args, **kwargs)

    @property
    def name(self) -> str:
        return "ollama"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_test_threat(category: StrideCategory) -> Threat:
    """Minimal valid Threat for unit tests — description length is not validated."""
    return Threat(
        name=f"Test {category.value} threat",
        stride_category=category,
        description=(
            "An attacker could exploit this vulnerability to gain unauthorized access "
            "by manipulating the system data flows and bypassing authentication mechanisms "
            "causing harm."
        ),
        target="Test Target",
        impact="medium",
        likelihood="medium",
        mitigations=["Mitigation A", "Mitigation B"],
    )


def _balanced_threats(per_category: int = 2) -> ThreatsList:
    """ThreatsList with `per_category` threats for every STRIDE category."""
    return ThreatsList(
        threats=[_make_test_threat(cat) for cat in StrideCategory for _ in range(per_category)]
    )


async def _collect_events(
    runner: PipelineRunner,
    description: str,
    framework: Framework,
) -> list[PipelineEvent]:
    """Helper to collect all events from a pipeline run."""
    events = []
    async for event in runner.run(description=description, framework=framework):
        events.append(event)
    return events


@pytest.mark.asyncio
async def test_runner_single_iteration_emits_all_steps():
    """Single iteration should emit: summarize, extract_assets, extract_flows,
    generate_threats, complete (no gap_analysis on final iteration)."""
    provider = MockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-1")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    step_statuses = [(e.step, e.status) for e in events]

    # Must have started+completed for summarize, assets, flows, threats
    assert (PipelineStep.SUMMARIZE, "started") in step_statuses
    assert (PipelineStep.SUMMARIZE, "completed") in step_statuses
    assert (PipelineStep.EXTRACT_ASSETS, "started") in step_statuses
    assert (PipelineStep.EXTRACT_ASSETS, "completed") in step_statuses
    assert (PipelineStep.EXTRACT_FLOWS, "started") in step_statuses
    assert (PipelineStep.EXTRACT_FLOWS, "completed") in step_statuses
    assert (PipelineStep.GENERATE_THREATS, "started") in step_statuses
    assert (PipelineStep.GENERATE_THREATS, "completed") in step_statuses

    # Must end with COMPLETE
    assert events[-1].step == PipelineStep.COMPLETE
    assert events[-1].status == "completed"

    # No gap analysis on single iteration
    gap_events = [e for e in events if e.step == PipelineStep.GAP_ANALYSIS]
    assert len(gap_events) == 0


@pytest.mark.asyncio
async def test_runner_three_iterations():
    """Three iterations: threat gen + gap analysis on iters 1-2, just threat gen on iter 3."""
    provider = MockProvider(gap_call_threshold=10)  # Never auto-stop
    config = PipelineConfig(
        max_iterations=3,
        # Disable saturation: MockProvider returns identical threats every iteration,
        # which would otherwise trigger a saturation stop on iteration 2 (ratio=1.0).
        dedup_saturation_threshold=1.1,
    )
    runner = PipelineRunner(provider=provider, config=config, model_id="test-3iter")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    # Should have gap analysis events for iterations 1 and 2
    gap_events = [
        e for e in events if e.step == PipelineStep.GAP_ANALYSIS and e.status == "completed"
    ]
    assert len(gap_events) == 2

    # Should have threat generation events for all 3 iterations
    threat_events = [
        e for e in events if e.step == PipelineStep.GENERATE_THREATS and e.status == "completed"
    ]
    assert len(threat_events) == 3

    # Complete event has total_threats > 0
    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["total_threats"] > 0
    assert complete.data["iterations_completed"] == 3

    # Complete event must include `gaps`: one entry per gap_analysis pass
    # (iterations 1 and 2 produce a gap; iteration 3 has no gap analysis step).
    assert "gaps" in complete.data
    assert isinstance(complete.data["gaps"], list)
    assert len(complete.data["gaps"]) == 2


@pytest.mark.asyncio
async def test_runner_stamps_each_threat_with_its_iteration(monkeypatch):
    """BB-30: threats from iteration 2 must not be saved as iteration 1."""
    from backend import dedup as dedup_module
    from backend.pipeline import runner as runner_module

    # MockProvider returns the same threats every pass, which real dedup would drop
    # from iteration 2; keep them so the stamp can be seen.
    monkeypatch.setattr(
        runner_module,
        "deduplicate_threats",
        lambda new_threats, existing_threats, threshold: dedup_module.DedupResult(
            threats=new_threats, removed_count=0
        ),
    )
    provider = MockProvider(gap_call_threshold=10)
    config = PipelineConfig(max_iterations=2, dedup_saturation_threshold=1.1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-iteration-stamp")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.data["iterations_completed"] == 2
    llm = [t for t in complete.data["threats"].threats if t.source == "llm"]
    assert {t.iteration_number for t in llm} == {1, 2}
    per_iteration = {n: sum(1 for t in llm if t.iteration_number == n) for n in (1, 2)}
    assert per_iteration[1] == per_iteration[2] > 0


@pytest.mark.asyncio
async def test_runner_stops_on_gap_satisfied():
    """Runner should stop early when gap analysis returns stop=True."""
    provider = MockProvider(gap_call_threshold=1)  # Stop after 1st gap call
    config = PipelineConfig(max_iterations=5)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-early-stop")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] == "gap_satisfied"
    assert complete.data["iterations_completed"] == 1

    # Should have exactly 1 gap analysis (the one that stopped)
    gap_events = [e for e in events if e.step == PipelineStep.GAP_ANALYSIS]
    assert len(gap_events) > 0


@pytest.mark.asyncio
async def test_runner_dual_framework():
    """Dual framework mode should generate both STRIDE and MAESTRO threats."""
    provider = MockProvider(gap_call_threshold=10)
    config = PipelineConfig(max_iterations=1, has_ai_components=True)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-dual")

    events = await _collect_events(runner, "An AI document classifier", Framework.STRIDE)

    # In dual mode, should see multiple GENERATE_THREATS completed events
    # (STRIDE + MAESTRO)
    threat_completed = [
        e for e in events if e.step == PipelineStep.GENERATE_THREATS and e.status == "completed"
    ]
    assert len(threat_completed) >= 2  # At least STRIDE + MAESTRO

    # Check that we got a "COMBINED" info event or dedup event
    threat_info = [
        e for e in events if e.step == PipelineStep.GENERATE_THREATS and e.status == "info"
    ]
    assert len(threat_info) > 0

    complete = events[-1]
    assert complete.data["total_threats"] > 0


@pytest.mark.asyncio
async def test_runner_emits_threat_count_in_events():
    """Threat generation completed events should include threat_count."""
    provider = MockProvider()
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-count")

    events = await _collect_events(runner, "A web app", Framework.STRIDE)

    threat_completed = [
        e for e in events if e.step == PipelineStep.GENERATE_THREATS and e.status == "completed"
    ]
    assert len(threat_completed) > 0
    for e in threat_completed:
        assert "threat_count" in e.data
        assert e.data["threat_count"] > 0


@pytest.mark.asyncio
async def test_runner_usage_summary_records_main_providers_effort():
    """The run's usage summary records the main provider's effective effort
    (PR B) — read from the provider at the end of the run, not configured
    separately, so a mid-run fallback-to-None would show up too."""
    provider = MockProvider(effort="medium")
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-effort-usage")

    events = await _collect_events(runner, "A web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.data["usage"]["effort"] == "medium"


@pytest.mark.asyncio
async def test_runner_provider_error_during_threats_degrades_gracefully():
    """ProviderError during threat generation degrades to rule-engine-only mode.

    Before the offline-fallback fix, this propagated as an exception. Now the
    pipeline catches it, emits a warning info event, and completes normally with
    stopped_reason='provider_offline'.
    """
    provider = MockProvider()
    provider.error_types.add(ThreatsList)  # Fail on threat generation
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-error")

    events = await _collect_events(runner, "A web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.status == "completed"
    assert complete.data["stopped_reason"] == "provider_offline"
    assert complete.data["iterations_completed"] == 0

    # A warning info event should mention the offline fallback
    info_events = [e for e in events if e.status == "info" and e.step == PipelineStep.RULE_ENGINE]
    assert any("rule-engine-only" in e.message for e in info_events)


@pytest.mark.asyncio
async def test_runner_refusal_is_flagged_and_counted():
    """A ProviderRefusalError degrades the same way a generic ProviderError
    does, but its info event and the run's usage summary mark it as a
    refusal rather than an indistinguishable provider failure (PR A)."""
    provider = MockProvider()
    provider.refusal_types.add(ThreatsList)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-refusal")

    events = await _collect_events(runner, "A web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] == "provider_offline"
    assert complete.data["usage"]["refusal_count"] == 1

    info_events = [e for e in events if e.status == "info" and e.step == PipelineStep.RULE_ENGINE]
    assert any(e.data.get("refusal") is True for e in info_events)


@pytest.mark.asyncio
async def test_runner_refusal_during_pre_loop_counts_once():
    """A refusal on the very first LLM call (summarize) must be counted
    exactly once — regression test for a bug where _call_step's own catch
    and the pre-loop handler each incremented the same exception."""
    provider = MockProvider()
    provider.refusal_types.add(SummaryState)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-refusal-preloop")

    events = await _collect_events(runner, "A web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.data["stopped_reason"] == "provider_offline"
    assert complete.data["usage"]["refusal_count"] == 1


@pytest.mark.asyncio
async def test_runner_refusal_on_fast_model_counts_once_and_falls_back_to_main():
    """A refusal on the fast model (extract_assets defaults to fast) is
    counted once and the run falls back to the main model rather than
    degrading to rule-engine-only."""
    main_provider = MockProvider()
    fast_provider = MockProvider()
    fast_provider.refusal_types.add(AssetsList)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(
        provider=main_provider,
        fast_provider=fast_provider,
        config=config,
        model_id="test-refusal-fast",
    )

    events = await _collect_events(runner, "A web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] != "provider_offline"
    assert complete.data["usage"]["refusal_count"] == 1

    fallback_events = [
        e for e in events if e.status == "info" and "retried on main model" in e.message
    ]
    assert len(fallback_events) == 1


@pytest.mark.asyncio
async def test_runner_provider_error_before_loop_skips_llm_steps():
    """ProviderError during summarize skips all LLM steps, jumps to rule engine."""
    provider = MockProvider()
    provider.error_types.add(SummaryState)  # Fail at the very first LLM call
    config = PipelineConfig(max_iterations=2)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-pre-loop")

    events = await _collect_events(runner, "A payment processing service", Framework.STRIDE)

    # No threat generation or gap analysis events — LLM was offline from step 1
    assert not any(e.step == PipelineStep.GENERATE_THREATS for e in events)
    assert not any(e.step == PipelineStep.GAP_ANALYSIS for e in events)

    # Rule engine should still have run
    assert any(e.step == PipelineStep.RULE_ENGINE and e.status == "completed" for e in events)

    complete = events[-1]
    assert complete.status == "completed"
    assert complete.data["stopped_reason"] == "provider_offline"
    assert complete.data["iterations_completed"] == 0


@pytest.mark.parametrize("failing_step", [SummaryState, AssetsList, FlowsList])
@pytest.mark.asyncio
async def test_extraction_with_the_provider_down_fails_without_rule_engine_threats(failing_step):
    """Re-extract with the LLM down used to fall through to the rule engine and
    save its threats, from a step that promises none (found in the PR #215 check)."""
    provider = MockProvider()
    provider.error_types.add(failing_step)
    runner = PipelineRunner(provider=provider, config=PipelineConfig(), model_id="test-extract")

    events = [
        e
        async for e in runner.run(
            description="A payment processing service",
            framework=Framework.STRIDE,
            stop_after="extraction",
        )
    ]

    assert not any(e.step == PipelineStep.RULE_ENGINE and e.status == "completed" for e in events)
    complete = events[-1]
    assert (complete.step, complete.status) == (PipelineStep.COMPLETE, "failed")
    assert "nothing was extracted" in complete.message
    assert "threats" not in (complete.data or {})
    assert sum(e.step == PipelineStep.COMPLETE for e in events) == 1


@pytest.mark.asyncio
async def test_seeded_extraction_events_are_marked_seeded():
    """The web route skips saving these: they carry the model's own stored context."""
    assets = AssetsList(assets=[Asset(type=AssetType.ASSET, name="API", description="")])
    flows = FlowsList(data_flows=[], trust_boundaries=[], threat_sources=[])
    runner = PipelineRunner(provider=MockProvider(), config=PipelineConfig(), model_id="seeded")

    events = [
        e
        async for e in runner.run(
            description="An API",
            framework=Framework.STRIDE,
            seeded_assets=assets,
            seeded_flows=flows,
            stop_after="extraction",
        )
    ]

    extraction = [
        e
        for e in events
        if e.step in (PipelineStep.EXTRACT_ASSETS, PipelineStep.EXTRACT_FLOWS)
        and e.status == "completed"
    ]
    assert len(extraction) == 2
    assert all(e.data["seeded"] is True for e in extraction)


# ---------------------------------------------------------------------------
# BB-34: extraction with no component assets is retried once
# ---------------------------------------------------------------------------


def _assets(*items: tuple[AssetType, str]) -> AssetsList:
    return AssetsList(assets=[Asset(type=t, name=n, description="") for t, n in items])


_ENTITIES_ONLY = _assets((AssetType.ENTITY, "User"), (AssetType.ENTITY, "Payment Gateway"))
_WITH_COMPONENT = _assets((AssetType.ENTITY, "User"), (AssetType.ASSET, "Orders DB"))


class _SequencedAssetsProvider(MockProvider):
    """Answers each AssetsList call with the next queued result (an exception is raised)."""

    def __init__(self, answers: list):
        super().__init__()
        self._answers = list(answers)
        self.asset_calls = 0

    async def generate_structured(self, prompt, response_model, *args, **kwargs):
        if response_model is AssetsList:
            self.asset_calls += 1
            self.calls.append({"response_model": AssetsList})
            answer = self._answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return await super().generate_structured(prompt, response_model, *args, **kwargs)


async def _extract_events(provider: MockProvider) -> list[PipelineEvent]:
    runner = PipelineRunner(provider=provider, config=PipelineConfig(), model_id="bb34")
    return [
        e
        async for e in runner.run(
            description="A shop", framework=Framework.STRIDE, stop_after="extraction"
        )
    ]


def _asset_names(events: list[PipelineEvent]) -> list[str]:
    done = [e for e in events if e.step == PipelineStep.EXTRACT_ASSETS and e.status == "completed"]
    assert len(done) == 1
    return [a.name for a in done[0].data["assets"].assets]


def _warnings(events: list[PipelineEvent]) -> list[PipelineEvent]:
    return [
        e
        for e in events
        if e.status == "info" and (e.data or {}).get("warning") == "no_component_assets"
    ]


@pytest.mark.asyncio
async def test_extraction_with_no_components_is_retried_once_and_uses_the_retry():
    provider = _SequencedAssetsProvider([_ENTITIES_ONLY, _WITH_COMPONENT])

    events = await _extract_events(provider)

    assert provider.asset_calls == 2
    assert [e.data["retry"] for e in _warnings(events)] == [True]
    assert _asset_names(events) == ["User", "Orders DB"]
    assert events[-1].status == "completed"


@pytest.mark.asyncio
async def test_extraction_retry_with_no_components_again_does_not_loop():
    provider = _SequencedAssetsProvider([_ENTITIES_ONLY, _assets(), _WITH_COMPONENT])

    events = await _extract_events(provider)

    assert provider.asset_calls == 2
    assert [e.data["retry"] for e in _warnings(events)] == [True, False]
    assert _asset_names(events) == ["User", "Payment Gateway"]
    assert events[-1].status == "completed"


@pytest.mark.asyncio
async def test_a_failed_extraction_retry_keeps_the_first_result():
    provider = _SequencedAssetsProvider(
        [_ENTITIES_ONLY, ProviderError(provider="mock", message="down")]
    )

    events = await _extract_events(provider)

    assert provider.asset_calls == 2
    assert _asset_names(events) == ["User", "Payment Gateway"]
    assert events[-1].status == "completed"


@pytest.mark.asyncio
async def test_extraction_with_a_component_is_not_retried():
    provider = _SequencedAssetsProvider([_WITH_COMPONENT, _ENTITIES_ONLY])

    events = await _extract_events(provider)

    assert provider.asset_calls == 1
    assert _warnings(events) == []


@pytest.mark.asyncio
async def test_runner_provider_error_mid_iterations_preserves_completed_threats():
    """ProviderError on iteration 2 preserves threats from completed iteration 1."""
    call_count = 0

    class _FailOnSecondThreatCall(MockProvider):
        async def generate_structured(self, prompt, response_model, **kwargs):
            nonlocal call_count
            # Default scoring_method ("dread") requests ThreatsListDreadOnly,
            # not ThreatsList — see backend/models/state.py's _ThreatDreadOnly.
            if response_model in (ThreatsList, ThreatsListDreadOnly):
                call_count += 1
                if call_count >= 2:
                    raise ProviderError("mock", "Rate limit on call 2")
            return await super().generate_structured(prompt, response_model, **kwargs)

    provider = _FailOnSecondThreatCall(gap_call_threshold=10)
    config = PipelineConfig(max_iterations=3)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-mid")

    events = await _collect_events(runner, "A database-backed web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.status == "completed"
    assert complete.data["stopped_reason"] == "provider_offline"
    # Iteration 1 completed before the failure
    assert complete.data["iterations_completed"] == 1
    # Threats from iteration 1 survive
    assert complete.data["total_threats"] > 0


@pytest.mark.asyncio
async def test_runner_provider_error_during_gap_analysis_preserves_threats():
    """ProviderError in gap analysis still yields the threats from that iteration."""
    provider = MockProvider()
    provider.error_types.add(GapAnalysis)  # Fail on gap analysis
    config = PipelineConfig(max_iterations=3)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-gap-fail")

    events = await _collect_events(runner, "A file-sharing web app", Framework.STRIDE)

    complete = events[-1]
    assert complete.status == "completed"
    assert complete.data["stopped_reason"] == "provider_offline"
    # Threats from completed iteration 1 are preserved
    assert complete.data["total_threats"] > 0

    # Exactly 1 threat generation completed (iteration 1 finished before gap failed)
    threat_completed = [
        e for e in events if e.step == PipelineStep.GENERATE_THREATS and e.status == "completed"
    ]
    assert len(threat_completed) == 1


@pytest.mark.asyncio
async def test_run_pipeline_for_model_convenience():
    """Convenience function should yield events like the runner."""
    provider = MockProvider(gap_call_threshold=1)
    events = []
    async for event in run_pipeline_for_model(
        model_id="convenience-test",
        description="A document sharing web app",
        framework=Framework.STRIDE,
        provider=provider,
        max_iterations=1,
    ):
        events.append(event)

    assert len(events) > 0
    assert events[-1].step == PipelineStep.COMPLETE
    assert events[-1].status == "completed"


@pytest.mark.asyncio
async def test_run_pipeline_for_model_defaults_temperature_from_settings(monkeypatch):
    """When no temperature is passed, PipelineConfig falls back to settings.default_temperature."""
    import backend.pipeline.runner as runner_module

    monkeypatch.setattr(runner_module.settings, "default_temperature", 0.42)
    captured = {}
    orig_init = runner_module.PipelineRunner.__init__

    def spy_init(self, *args, **kwargs):
        captured["config"] = kwargs.get("config") or args[1]
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(runner_module.PipelineRunner, "__init__", spy_init)

    provider = MockProvider(gap_call_threshold=1)
    async for _ in run_pipeline_for_model(
        model_id="temp-test-default",
        description="A document sharing web app",
        framework=Framework.STRIDE,
        provider=provider,
        max_iterations=1,
    ):
        pass

    assert captured["config"].temperature == 0.42


@pytest.mark.asyncio
async def test_run_pipeline_for_model_honors_explicit_temperature(monkeypatch):
    """An explicit temperature argument overrides settings.default_temperature."""
    import backend.pipeline.runner as runner_module

    monkeypatch.setattr(runner_module.settings, "default_temperature", 0.2)
    captured = {}
    orig_init = runner_module.PipelineRunner.__init__

    def spy_init(self, *args, **kwargs):
        captured["config"] = kwargs.get("config") or args[1]
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(runner_module.PipelineRunner, "__init__", spy_init)

    provider = MockProvider(gap_call_threshold=1)
    async for _ in run_pipeline_for_model(
        model_id="temp-test-explicit",
        description="A document sharing web app",
        framework=Framework.STRIDE,
        provider=provider,
        max_iterations=1,
        temperature=0.9,
    ):
        pass

    assert captured["config"].temperature == 0.9


# ---------------------------------------------------------------------------
# Unit tests: _is_stride_coverage_balanced
# ---------------------------------------------------------------------------


def test_stride_coverage_balanced_all_categories_met():
    """Returns True when every STRIDE category has at least min_per_category threats."""
    assert _is_stride_coverage_balanced(_balanced_threats(per_category=2)) is True


def test_stride_coverage_balanced_one_per_category_not_enough():
    """Returns False with exactly 1 threat per category (default threshold is 2)."""
    one_each = ThreatsList(threats=[_make_test_threat(cat) for cat in StrideCategory])
    assert _is_stride_coverage_balanced(one_each) is False


def test_stride_coverage_balanced_one_category_short():
    """Returns False when any single STRIDE category is below the threshold."""
    # Build 2 per category for everything except SPOOFING (only 1)
    threats = ThreatsList(
        threats=[
            _make_test_threat(cat)
            for cat in StrideCategory
            for _ in range(2)
            if cat != StrideCategory.SPOOFING
        ]
        + [_make_test_threat(StrideCategory.SPOOFING)]  # only 1
    )
    assert _is_stride_coverage_balanced(threats) is False


def test_stride_coverage_balanced_empty_list():
    """Returns False for an empty threat catalog."""
    assert _is_stride_coverage_balanced(ThreatsList(threats=[])) is False


def test_stride_coverage_balanced_custom_threshold():
    """Respects a non-default min_per_category argument."""
    # 2 per category passes the default threshold of 2 but not 3
    threats = _balanced_threats(per_category=2)
    assert _is_stride_coverage_balanced(threats, min_per_category=2) is True
    assert _is_stride_coverage_balanced(threats, min_per_category=3) is False


# ---------------------------------------------------------------------------
# Integration test: STRIDE short-circuit skips LLM gap analysis
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_runner_stride_short_circuit_skips_gap_analysis():
    """When all STRIDE categories reach min coverage, gap analysis LLM call is skipped.

    The gate fires before the gap-analysis started event, emits a synthetic
    GAP_ANALYSIS completed event with stop=True, and stops the iteration loop.
    """
    provider = MockProvider(gap_call_threshold=10)  # Would never auto-stop via LLM
    # Override ThreatsList responses to return 2 threats per STRIDE category (12 total)
    provider.response_overrides[ThreatsList] = _balanced_threats(per_category=2)

    config = PipelineConfig(max_iterations=5)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-short-circuit")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] == "gap_satisfied"
    assert complete.data["iterations_completed"] == 1

    # The deterministic gate should fire before any LLM gap call
    gap_started = [
        e for e in events if e.step == PipelineStep.GAP_ANALYSIS and e.status == "started"
    ]
    assert len(gap_started) == 0, "No LLM gap-analysis call should have been made"

    # Verify no GapAnalysis generate_structured call was issued to the provider
    gap_provider_calls = [c for c in provider.calls if c["response_model"] is GapAnalysis]
    assert len(gap_provider_calls) == 0, "Provider should not have received a GapAnalysis request"

    # Exactly one synthetic GAP_ANALYSIS completed event must have been emitted
    gap_completed = [
        e for e in events if e.step == PipelineStep.GAP_ANALYSIS and e.status == "completed"
    ]
    assert len(gap_completed) == 1
    assert gap_completed[0].data["stop"] is True


# ---------------------------------------------------------------------------
# Stop-condition tests: dedup saturation and min-iterations floor (Phase 2.1)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_runner_stops_on_dedup_saturation():
    """Saturation stop fires when ≥threshold fraction of new threats are duplicates.

    MockProvider returns the same 6 threats every iteration, so on iteration 2
    all new threats are cross-iteration duplicates (ratio=1.0 ≥ threshold=0.7).
    """
    provider = MockProvider(gap_call_threshold=10)  # Would never stop via gap
    config = PipelineConfig(
        max_iterations=5,
        dedup_saturation_threshold=0.7,
        min_iterations=1,
    )
    runner = PipelineRunner(provider=provider, config=config, model_id="test-saturation")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] == "dedup_saturated"
    assert complete.data["iterations_completed"] == 2

    saturation_events = [
        e
        for e in events
        if e.step == PipelineStep.GENERATE_THREATS
        and e.status == "info"
        and e.data.get("stopped_reason") == "dedup_saturated"
    ]
    assert len(saturation_events) == 1
    assert saturation_events[0].data["saturation_ratio"] >= 0.7


@pytest.mark.asyncio
async def test_runner_min_iterations_prevents_dedup_saturation_early_stop():
    """min_iterations floor suppresses saturation stop until the floor is reached.

    With min_iterations=3, the saturation stop (ratio=1.0 ≥ 0.7) cannot fire on
    iteration 2. The pipeline must reach at least iteration 3 before stopping.
    """
    provider = MockProvider(gap_call_threshold=10)
    config = PipelineConfig(
        max_iterations=5,
        dedup_saturation_threshold=0.7,
        min_iterations=3,
    )
    runner = PipelineRunner(provider=provider, config=config, model_id="test-sat-floor")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] == "dedup_saturated"
    assert complete.data["iterations_completed"] >= 3


@pytest.mark.asyncio
async def test_runner_min_iterations_prevents_gap_satisfied_early_stop():
    """min_iterations floor prevents gap_satisfied stop before the floor is reached.

    MockProvider signals stop=True on the very first gap call. With min_iterations=2,
    the pipeline must continue past iteration 1 and not stop via gap before iteration 2.
    """
    provider = MockProvider(gap_call_threshold=1)  # Signals stop on 1st gap call
    config = PipelineConfig(
        max_iterations=5,
        dedup_saturation_threshold=1.1,  # Disable saturation to isolate gap floor
        min_iterations=2,
    )
    runner = PipelineRunner(provider=provider, config=config, model_id="test-gap-floor")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["stopped_reason"] == "gap_satisfied"
    assert complete.data["iterations_completed"] >= 2


@pytest.mark.asyncio
async def test_runner_min_iterations_prevents_stride_short_circuit():
    """min_iterations floor suppresses the STRIDE balance short-circuit before the floor.

    All threats are balanced from iteration 1 (12 threats, 2 per category). With
    min_iterations=2, the short-circuit cannot fire on iteration 1 — the pipeline
    must proceed to LLM gap analysis on iteration 1 before stopping on iteration 2.
    """
    provider = MockProvider(gap_call_threshold=10)
    provider.response_overrides[ThreatsList] = _balanced_threats(per_category=2)
    config = PipelineConfig(
        max_iterations=5,
        dedup_saturation_threshold=1.1,  # Disable saturation to isolate STRIDE floor
        min_iterations=2,
    )
    runner = PipelineRunner(provider=provider, config=config, model_id="test-stride-floor")

    events = await _collect_events(runner, "A document sharing app", Framework.STRIDE)

    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert complete.data["iterations_completed"] >= 2
    assert complete.data["stopped_reason"] == "gap_satisfied"

    # Iteration 1 must have proceeded to LLM gap analysis (not short-circuited)
    gap_started = [
        e for e in events if e.step == PipelineStep.GAP_ANALYSIS and e.status == "started"
    ]
    assert len(gap_started) >= 1, "Iteration 1 should have proceeded to LLM gap analysis"


# ---------------------------------------------------------------------------
# Logging: zero-threat detection and consecutive-zero warning (Feature 1)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_zero_threat_info_event_emitted():
    """When LLM returns zero threats, an info event with warning=zero_threats is emitted."""
    provider = MockProvider(gap_call_threshold=1)
    provider.response_overrides[ThreatsList] = ThreatsList(threats=[])
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-zero")

    events = await _collect_events(runner, "A simple web app", Framework.STRIDE)

    zero_events = [
        e
        for e in events
        if e.step == PipelineStep.ITERATE
        and e.status == "info"
        and isinstance(e.data, dict)
        and e.data.get("warning") == "zero_threats"
    ]
    assert len(zero_events) >= 1, "Expected at least one zero_threats info event"


@pytest.mark.asyncio
async def test_consecutive_zero_threat_event():
    """After 2+ consecutive zero-threat iterations, a consecutive_zero_iterations event is emitted.

    min_iterations=3 suppresses gap/saturation early-stop gates so we can observe
    both consecutive zero iterations before any stop condition fires.
    """
    provider = MockProvider(gap_call_threshold=10)
    provider.response_overrides[ThreatsList] = ThreatsList(threats=[])
    config = PipelineConfig(
        max_iterations=3,
        min_iterations=3,
        dedup_saturation_threshold=1.1,  # Disable saturation to avoid early stop
    )
    runner = PipelineRunner(provider=provider, config=config, model_id="test-consec-zero")

    events = await _collect_events(runner, "A simple web app", Framework.STRIDE)

    consec_events = [
        e
        for e in events
        if e.step == PipelineStep.ITERATE
        and e.status == "info"
        and isinstance(e.data, dict)
        and "consecutive_zero_iterations" in e.data
    ]
    assert len(consec_events) >= 1, "Expected a consecutive_zero_iterations info event"
    assert consec_events[0].data["consecutive_zero_iterations"] >= 2


# ---------------------------------------------------------------------------
# Multi-diagram handling (5a-1)
# ---------------------------------------------------------------------------


def _mermaid_diagram(name: str) -> DiagramData:
    return DiagramData(
        format=DiagramFormat.MERMAID,
        source_path=f"{name}.mmd",
        mermaid_source="graph TD\n  A-->B",
        name=name,
    )


def _image_diagram(name: str) -> DiagramData:
    return DiagramData(
        format=DiagramFormat.PNG,
        source_path=f"{name}.png",
        base64_data="aGVsbG8=",
        media_type="image/png",
        size_bytes=1000,
        name=name,
    )


def _calls_for(provider, response_model) -> list[dict]:
    """provider.calls entries whose response_model matches, tolerating the
    ThreatsList/ThreatsListDreadOnly dread-only substitution generate_threats
    makes internally."""
    if response_model is ThreatsList:
        return [
            c for c in provider.calls if c["response_model"] in (ThreatsList, ThreatsListDreadOnly)
        ]
    return [c for c in provider.calls if c["response_model"] is response_model]


@pytest.mark.asyncio
async def test_runner_ollama_degrade_emits_vision_unsupported_event():
    """Ollama + an image diagram: one vision_unsupported info event, images
    dropped on every call that would otherwise send them (summarize,
    extract_assets, extract_flows — the only 3 calls that ever carry
    images), Mermaid unaffected. Iteration calls (generate_threats,
    gap_analysis) never get images regardless of provider."""
    provider = _OllamaMockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-ollama")

    diagrams = [_mermaid_diagram("flow"), _image_diagram("arch")]
    events = [
        e
        async for e in runner.run(
            description="A document sharing app",
            framework=Framework.STRIDE,
            diagrams=diagrams,
        )
    ]

    warnings = [
        e
        for e in events
        if e.status == "info"
        and isinstance(e.data, dict)
        and e.data.get("warning") == "vision_unsupported"
    ]
    assert len(warnings) == 1
    assert warnings[0].data["ignored"] == ["arch"]

    for response_model in (SummaryState, AssetsList, FlowsList):
        calls = _calls_for(provider, response_model)
        assert calls, f"expected at least one {response_model.__name__} call"
        for call in calls:
            assert not call["images"], f"{response_model.__name__} call got images on Ollama"

    for response_model in (ThreatsList, GapAnalysis):
        for call in _calls_for(provider, response_model):
            assert not call["images"], f"{response_model.__name__} iteration call got images"


@pytest.mark.asyncio
async def test_runner_non_ollama_provider_keeps_images():
    """A non-Ollama provider sends the image diagram's bytes on each of the
    3 extraction calls, but iteration calls (generate_threats,
    gap_analysis) still never get images — that's unconditional, not just
    an Ollama-degrade behavior."""
    provider = MockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-anthropic")

    diagrams = [_image_diagram("arch")]
    events = [
        e
        async for e in runner.run(
            description="A document sharing app",
            framework=Framework.STRIDE,
            diagrams=diagrams,
        )
    ]

    warnings = [
        e
        for e in events
        if isinstance(e.data, dict) and e.data.get("warning") == "vision_unsupported"
    ]
    assert warnings == []

    for response_model in (SummaryState, AssetsList, FlowsList):
        calls = _calls_for(provider, response_model)
        assert calls, f"expected at least one {response_model.__name__} call"
        for call in calls:
            assert call["images"], f"{response_model.__name__} call should have received images"

    for response_model in (ThreatsList, GapAnalysis):
        for call in _calls_for(provider, response_model):
            assert not call["images"], f"{response_model.__name__} iteration call got images"


class _BedrockTextOnlyMockProvider(MockProvider):
    """MockProvider that identifies as a text-only Bedrock model (e.g.
    gpt-oss/Qwen/DeepSeek), to exercise the per-model (not per-provider)
    image-support degrade path (PR A)."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("supports_images", False)
        super().__init__(*args, **kwargs)

    @property
    def name(self) -> str:
        return "bedrock"

    @property
    def model(self) -> str:
        return "openai.gpt-oss-120b-1:0"


@pytest.mark.asyncio
async def test_runner_text_only_bedrock_model_degrades_like_ollama():
    """A text-only Bedrock model (gpt-oss/Qwen/DeepSeek) gets the same
    vision_unsupported degrade as Ollama, driven by supports_images rather
    than a provider-name check — the run continues on the LLM, it doesn't
    fall back to the rule engine."""
    provider = _BedrockTextOnlyMockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-bedrock-text-only")

    diagrams = [_mermaid_diagram("flow"), _image_diagram("arch")]
    events = [
        e
        async for e in runner.run(
            description="A document sharing app",
            framework=Framework.STRIDE,
            diagrams=diagrams,
        )
    ]

    warnings = [
        e
        for e in events
        if e.status == "info"
        and isinstance(e.data, dict)
        and e.data.get("warning") == "vision_unsupported"
    ]
    assert len(warnings) == 1
    assert warnings[0].data["ignored"] == ["arch"]
    assert "bedrock" in warnings[0].message

    for response_model in (SummaryState, AssetsList, FlowsList):
        calls = _calls_for(provider, response_model)
        assert calls, f"expected at least one {response_model.__name__} call"
        for call in calls:
            assert not call["images"], f"{response_model.__name__} call got images"

    complete_events = [e for e in events if e.step == PipelineStep.COMPLETE]
    assert complete_events
    assert complete_events[-1].status == "completed"
    assert complete_events[-1].data["threats"].threats, "run should still produce LLM threats"


@pytest.mark.asyncio
async def test_runner_image_support_is_checked_per_call_not_just_main_provider():
    """A main provider that supports images routed with a fast provider that
    doesn't must not send images on the fast-routed steps (extract_assets,
    extract_flows default to fast) — only the main-routed steps (summarize)
    should get them. Regression test: with_images was previously derived
    only from the main provider's capability, so a text-only fast model
    would get sent an image and 400."""
    main_provider = MockProvider()
    fast_provider = _BedrockTextOnlyMockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(
        provider=main_provider,
        fast_provider=fast_provider,
        config=config,
        model_id="test-mixed-image-support",
    )

    diagrams = [_image_diagram("arch")]
    events = [
        e
        async for e in runner.run(
            description="A document sharing app",
            framework=Framework.STRIDE,
            diagrams=diagrams,
        )
    ]

    complete_events = [e for e in events if e.step == PipelineStep.COMPLETE]
    assert complete_events
    assert complete_events[-1].status == "completed"

    summarize_calls = _calls_for(main_provider, SummaryState)
    assert summarize_calls, "expected at least one SummaryState call on main"
    for call in summarize_calls:
        assert call["images"], "summarize runs on main and should get the image"

    for provider, response_model in (
        (fast_provider, AssetsList),
        (fast_provider, FlowsList),
    ):
        calls = _calls_for(provider, response_model)
        assert calls, f"expected at least one {response_model.__name__} call on the fast provider"
        for call in calls:
            assert not call["images"], (
                f"{response_model.__name__} ran on the text-only fast provider "
                "and must not have received the image"
            )

    fast_warnings = [
        e
        for e in events
        if e.status == "info"
        and isinstance(e.data, dict)
        and e.data.get("warning") == "vision_unsupported"
        and "fast" in e.message
    ]
    assert len(fast_warnings) == 1
    assert fast_warnings[0].data["ignored"] == ["arch"]
    assert set(fast_warnings[0].data["steps"]) == {"extract_assets", "extract_flows"}


@pytest.mark.asyncio
async def test_runner_invalid_diagram_set_ends_as_failed_event_not_exception():
    """Too many diagrams must end the stream with a failed event, not raise."""
    provider = MockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-bad-diagrams")

    too_many = [_mermaid_diagram(f"d{i}") for i in range(6)]

    events = []
    async for e in runner.run(
        description="A document sharing app",
        framework=Framework.STRIDE,
        diagrams=too_many,
    ):
        events.append(e)

    assert len(events) == 1
    assert events[0].step == PipelineStep.COMPLETE
    assert events[0].status == "failed"


@pytest.mark.asyncio
async def test_runner_mutation_check_disabling_validate_diagram_set(monkeypatch):
    """Mutation check: if the runner stops calling validate_diagram_set, an
    over-the-limit diagram set silently runs instead of failing."""
    import backend.pipeline.runner as runner_module

    monkeypatch.setattr(runner_module, "validate_diagram_set", lambda diagrams: diagrams)

    provider = MockProvider(gap_call_threshold=1)
    config = PipelineConfig(max_iterations=1)
    runner = PipelineRunner(provider=provider, config=config, model_id="test-mutation")

    too_many = [_mermaid_diagram(f"d{i}") for i in range(6)]

    events = [
        e
        async for e in runner.run(
            description="A document sharing app",
            framework=Framework.STRIDE,
            diagrams=too_many,
        )
    ]

    failed = [e for e in events if e.status == "failed"]
    assert failed == [], "With validate_diagram_set disabled, the over-limit set must not fail"


@pytest.mark.asyncio
async def test_runner_cvss_scoring_reaches_rule_engine_threats():
    """F3: a cvss run's rule-engine threats carry a score, including in the
    rules-only fallback (provider offline from the first call)."""
    provider = MockProvider()
    provider.error_types.add(SummaryState)
    config = PipelineConfig(max_iterations=1, scoring_method="cvss")
    runner = PipelineRunner(provider=provider, config=config, model_id="test-f3")

    events = await _collect_events(
        runner,
        "A web app with JWT authentication, a PostgreSQL database and Redis sessions",
        Framework.STRIDE,
    )

    threats = events[-1].data["threats"].threats
    rule_threats = [t for t in threats if t.source == "rule_engine"]
    assert rule_threats
    assert all(t.cvss is not None and t.cvss_score is not None for t in rule_threats)
