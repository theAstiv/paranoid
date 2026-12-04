"""Cache keys and summary reuse in PipelineRunner (Phase 2 A7, D7).

A Re-run passes the previous version's summary and code summary with their
cache keys. The runner reuses an output only when the key it computes for the
step now is the same: any change to the inputs, the provider or model, the
temperature, the prompt modules or the diagrams recomputes it.
"""

import pytest

from backend.models.enums import DiagramFormat, Framework
from backend.models.extended import CodeContext, CodeSummary, DiagramData, ReusableOutputs
from backend.models.state import AssetsList, SummaryState
from backend.pipeline import runner as runner_module
from backend.pipeline.runner import (
    PipelineConfig,
    PipelineRunner,
    PipelineStep,
    run_pipeline_for_model,
)
from tests.fixtures.pipeline import make_assets, make_code_context, make_flows
from tests.mock_provider import MockProvider


DESCRIPTION = "A document sharing app with an API in front of Postgres."


class OtherModelProvider(MockProvider):
    @property
    def model(self) -> str:
        return "mock-v2"


def _diagram(source: str) -> DiagramData:
    return DiagramData(
        format=DiagramFormat.MERMAID, source_path="arch.mmd", name="arch", mermaid_source=source
    )


async def _extract(
    provider: MockProvider,
    *,
    description: str = DESCRIPTION,
    code_context: CodeContext | None = None,
    diagrams: list[DiagramData] | None = None,
    temperature: float | None = None,
    reusable: ReusableOutputs | None = None,
) -> list:
    return [
        event
        async for event in run_pipeline_for_model(
            model_id="reuse-test",
            description=description,
            framework=Framework.STRIDE,
            provider=provider,
            code_context=code_context,
            diagrams=diagrams,
            temperature=temperature,
            stop_after="extraction",
            reusable=reusable,
        )
    ]


def _complete(events: list):
    return next(e for e in events if e.step == PipelineStep.COMPLETE)


def _reusable(events: list, from_version: int = 3) -> ReusableOutputs:
    """What the version written from this run would offer the next Re-run."""
    data = _complete(events).data
    code_event = next(
        (
            e
            for e in events
            if e.step == PipelineStep.SUMMARIZE_CODE and e.status in ("completed", "reused")
        ),
        None,
    )
    return ReusableOutputs(
        from_version=from_version,
        summary=data["summary"],
        code_summary=code_event.data["code_summary"] if code_event else None,
        cache_keys=data["cache_keys"],
    )


def _calls(provider: MockProvider, response_model: type) -> int:
    return sum(1 for c in provider.calls if c["response_model"] is response_model)


def _statuses(events: list, step: PipelineStep) -> list[str]:
    return [e.status for e in events if e.step == step]


@pytest.mark.asyncio
async def test_identical_key_reuses_summary_and_code_summary():
    first = await _extract(MockProvider(), code_context=make_code_context())
    previous = _reusable(first)
    assert set(previous.cache_keys) == {"summarize", "summarize_code"}

    provider = MockProvider()
    second = await _extract(provider, code_context=make_code_context(), reusable=previous)

    assert _calls(provider, SummaryState) == 0
    assert "reused" in _statuses(second, PipelineStep.SUMMARIZE)
    assert "reused" in _statuses(second, PipelineStep.SUMMARIZE_CODE)
    assert "completed" not in _statuses(second, PipelineStep.SUMMARIZE)
    # The reused outputs and their keys go into this run's version too.
    complete = _complete(second).data
    assert complete["summary"] == previous.summary
    assert complete["cache_keys"] == previous.cache_keys


@pytest.mark.asyncio
async def test_unchanged_reruns_keep_reusing_both_summaries():
    """A Re-run's version carries the reused outputs, so the next Re-run reuses them too.

    Full runs seeded with the stored context, as Results' Re-run makes them,
    each with the same code context (the route extracts it from the model's
    code source again).
    """

    async def rerun(provider: MockProvider, reusable: ReusableOutputs | None) -> list:
        return [
            event
            async for event in run_pipeline_for_model(
                model_id="reuse-test",
                description=DESCRIPTION,
                framework=Framework.STRIDE,
                provider=provider,
                code_context=make_code_context(),
                max_iterations=1,
                seeded_assets=make_assets(),
                seeded_flows=make_flows(),
                reusable=reusable,
            )
        ]

    first = await rerun(MockProvider(), None)
    assert _complete(first).data["code_summary"] is not None
    previous = _reusable(first, from_version=1)

    for from_version in (1, 2):
        provider = MockProvider()
        events = await rerun(provider, previous)

        assert _calls(provider, SummaryState) == 0
        assert _calls(provider, CodeSummary) == 0
        assert "reused" in _statuses(events, PipelineStep.SUMMARIZE)
        assert "reused" in _statuses(events, PipelineStep.SUMMARIZE_CODE)
        reused = next(
            e for e in events if e.step == PipelineStep.SUMMARIZE_CODE and e.status == "reused"
        )
        assert reused.data["from_version"] == from_version
        complete = _complete(events).data
        # What this Re-run's version saves: the next one reuses it in turn.
        assert complete["code_summary"] == previous.code_summary
        assert complete["cache_keys"] == previous.cache_keys
        previous = _reusable(events, from_version=from_version + 1)


@pytest.mark.asyncio
async def test_reused_event_names_the_version():
    previous = _reusable(await _extract(MockProvider()), from_version=7)

    events = await _extract(MockProvider(), reusable=previous)

    reused = next(e for e in events if e.step == PipelineStep.SUMMARIZE and e.status == "reused")
    assert reused.data["from_version"] == 7
    assert reused.data["summary"] == previous.summary
    assert "v7" in reused.message
    assert '"status": "reused"' in reused.to_sse_format()


@pytest.mark.asyncio
async def test_no_previous_outputs_computes_as_before():
    provider = MockProvider()
    events = await _extract(provider)

    assert _calls(provider, SummaryState) == 1
    assert "reused" not in _statuses(events, PipelineStep.SUMMARIZE)


@pytest.mark.asyncio
async def test_changed_model_recomputes():
    previous = _reusable(await _extract(MockProvider()))

    provider = OtherModelProvider()
    events = await _extract(provider, reusable=previous)

    assert _calls(provider, SummaryState) == 1
    assert "reused" not in _statuses(events, PipelineStep.SUMMARIZE)
    assert _complete(events).data["cache_keys"]["summarize"] != previous.cache_keys["summarize"]


@pytest.mark.asyncio
async def test_changed_temperature_recomputes():
    previous = _reusable(await _extract(MockProvider(), temperature=0.2))

    provider = MockProvider()
    await _extract(provider, temperature=0.7, reusable=previous)

    assert _calls(provider, SummaryState) == 1


@pytest.mark.asyncio
async def test_changed_prompt_module_recomputes(monkeypatch):
    previous = _reusable(await _extract(MockProvider()))
    real_digest = runner_module._module_digest

    def edited(name: str) -> str:
        return "edited" if name == "backend.pipeline.prompts.stride" else real_digest(name)

    monkeypatch.setattr(runner_module, "_module_digest", edited)
    provider = MockProvider()
    await _extract(provider, reusable=previous)

    assert _calls(provider, SummaryState) == 1


@pytest.mark.asyncio
async def test_changed_diagram_recomputes_and_same_diagram_reuses():
    previous = _reusable(await _extract(MockProvider(), diagrams=[_diagram("graph TD; A-->B")]))

    changed = MockProvider()
    await _extract(changed, diagrams=[_diagram("graph TD; A-->C")], reusable=previous)
    same = MockProvider()
    await _extract(same, diagrams=[_diagram("graph TD; A-->B")], reusable=previous)

    assert _calls(changed, SummaryState) == 1
    assert _calls(same, SummaryState) == 0


@pytest.mark.asyncio
async def test_changed_description_recomputes():
    previous = _reusable(await _extract(MockProvider()))

    provider = MockProvider()
    await _extract(provider, description=DESCRIPTION + " It also sends email.", reusable=previous)

    assert _calls(provider, SummaryState) == 1


@pytest.mark.asyncio
async def test_changed_code_recomputes_both_steps():
    previous = _reusable(await _extract(MockProvider(), code_context=make_code_context()))
    code = make_code_context()
    code.files[0].content += "\n# a new line\n"

    provider = MockProvider()
    events = await _extract(provider, code_context=code, reusable=previous)

    assert "reused" not in _statuses(events, PipelineStep.SUMMARIZE)
    assert "reused" not in _statuses(events, PipelineStep.SUMMARIZE_CODE)


@pytest.mark.asyncio
async def test_key_without_output_is_not_reused():
    previous = _reusable(await _extract(MockProvider()))
    previous.summary = None

    provider = MockProvider()
    await _extract(provider, reusable=previous)

    assert _calls(provider, SummaryState) == 1


@pytest.mark.asyncio
async def test_offline_provider_leaves_no_summary_to_reuse():
    """The description stands in for the summary then; it must not be cached as one.

    Summarize succeeds here and asset extraction fails, so the run did key a
    summary before the provider went offline and replaced it.
    """
    provider = MockProvider()
    provider.error_types.add(AssetsList)

    events = [
        event
        async for event in run_pipeline_for_model(
            model_id="reuse-test",
            description=DESCRIPTION,
            framework=Framework.STRIDE,
            provider=provider,
            max_iterations=1,
        )
    ]

    complete = _complete(events)
    assert complete.status == "completed"
    assert complete.data["summary"] is None
    assert "summarize" not in complete.data["cache_keys"]


def test_cache_key_covers_provider_model_temperature_and_diagrams():
    def key(provider=None, temperature=0.2, diagrams=None, inputs="x"):
        runner = PipelineRunner(
            provider=provider or MockProvider(),
            config=PipelineConfig(temperature=temperature),
            model_id="m",
        )
        runner._diagram_digests = runner_module._diagram_digests(diagrams)
        return runner._cache_key(PipelineStep.SUMMARIZE, inputs)

    base = key()
    assert key() == base
    assert key(provider=OtherModelProvider()) != base
    assert key(provider=MockProvider(effort="high")) != base
    assert key(temperature=0.3) != base
    assert key(diagrams=[_diagram("graph TD; A-->B")]) != base
    assert key(inputs="y") != base


def test_prompt_version_follows_the_step_modules(monkeypatch):
    summarize = runner_module._prompt_version("summarize")
    assert summarize != runner_module._prompt_version("summarize_code")
    real_digest = runner_module._module_digest

    monkeypatch.setattr(
        runner_module,
        "_module_digest",
        lambda name: "edited" if name.endswith("code_summary") else real_digest(name),
    )

    assert runner_module._prompt_version("summarize") == summarize
    assert runner_module._prompt_version("summarize_code") != summarize


@pytest.mark.asyncio
async def test_pipeline_runs_rows_store_the_cache_key(test_db):
    from backend.db import crud

    model_id = await crud.create_threat_model("Reuse", DESCRIPTION, "mock", "mock-v1")
    runner = PipelineRunner(
        provider=MockProvider(),
        config=PipelineConfig(max_iterations=1),
        model_id=model_id,
        persist_usage=True,
    )
    events = [
        e
        async for e in runner.run(
            description=DESCRIPTION, framework=Framework.STRIDE, stop_after="extraction"
        )
    ]

    rows = await crud.list_pipeline_runs(model_id)
    by_step = {r["step"]: r for r in rows}
    assert by_step["summarize"]["cache_key"] == _complete(events).data["cache_keys"]["summarize"]
    assert all(r["cache_key"] for r in rows)
    # The audit's input_hash is unchanged: the inputs alone, not the key.
    assert by_step["summarize"]["input_hash"] != by_step["summarize"]["cache_key"]
