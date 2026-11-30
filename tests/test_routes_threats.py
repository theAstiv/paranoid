"""Tests for /api/threats routes.

Covers CRUD, status patching, and 404 paths.
Attack tree / test case generation endpoints require a live LLM provider
and are not tested here (covered by pipeline integration tests).
"""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from backend.db import crud
from backend.main import app
from backend.models.usage import ModelUsage, StepRun
from backend.providers.base import ProviderError, ProviderRefusalError
from backend.providers.usage import build_run_usage


@pytest.fixture
async def client(test_db):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.fixture
async def saved_threat(test_db):
    """Create a model + threat and return the threat record."""
    model_id = await crud.create_threat_model(
        title="Auth Service",
        description="OAuth2 service with JWT and Redis session store",
        provider="anthropic",
        model="claude-sonnet-4",
    )
    threat_id = await crud.create_threat(
        model_id=model_id,
        name="Session Hijacking",
        description=(
            "An attacker steals a valid session token via XSS or network sniffing "
            "to impersonate an authenticated user and gain unauthorized access"
        ),
        target="Session Store",
        impact="High",
        likelihood="Medium",
        mitigations=["HttpOnly cookies", "Secure flag", "CSRF tokens"],
        stride_category="Spoofing",
    )
    return await crud.get_threat(threat_id)


# ---------------------------------------------------------------------------
# GET /api/threats/{threat_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_threat_returns_record(client, saved_threat):
    resp = await client.get(f"/api/threats/{saved_threat['id']}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == saved_threat["id"]
    assert data["name"] == "Session Hijacking"
    assert isinstance(data["mitigations"], list)


@pytest.mark.asyncio
async def test_get_threat_404(client):
    resp = await client.get("/api/threats/nonexistent-id")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# PATCH /api/threats/{threat_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_patch_threat_status(client, saved_threat):
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"status": "approved"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "approved"


@pytest.mark.asyncio
async def test_patch_threat_approve_embeds_vector(client, saved_threat):
    """Approving a threat embeds it, scoped to its model's project."""
    with (
        patch(
            "backend.routes.threats.crud_projects.resolve_project_id_from_model",
            new=AsyncMock(return_value="proj-uuid-1"),
        ),
        patch(
            "backend.routes.threats.vectors.upsert_threat_vector", new=AsyncMock()
        ) as mock_upsert,
    ):
        resp = await client.patch(
            f"/api/threats/{saved_threat['id']}",
            json={"status": "approved"},
        )

    assert resp.status_code == 200
    mock_upsert.assert_awaited_once()
    assert mock_upsert.await_args.kwargs["threat_id"] == saved_threat["id"]
    assert mock_upsert.await_args.kwargs["source"] == "approved"
    assert mock_upsert.await_args.kwargs["project_id"] == "proj-uuid-1"
    assert "Session Hijacking" in mock_upsert.await_args.kwargs["text"]


@pytest.mark.asyncio
async def test_patch_threat_approve_embed_failure_does_not_break_response(client, saved_threat):
    """Embedding is best-effort — a failure must not surface as a 500."""
    with patch(
        "backend.routes.threats.vectors.upsert_threat_vector",
        new=AsyncMock(side_effect=RuntimeError("embedding model unavailable")),
    ):
        resp = await client.patch(
            f"/api/threats/{saved_threat['id']}",
            json={"status": "approved"},
        )

    assert resp.status_code == 200
    assert resp.json()["status"] == "approved"


@pytest.mark.asyncio
async def test_patch_threat_unapprove_removes_vector(client, saved_threat):
    """Moving a threat away from 'approved' removes its stale vector."""
    with patch("backend.routes.threats.vectors.upsert_threat_vector", new=AsyncMock()):
        await client.patch(f"/api/threats/{saved_threat['id']}", json={"status": "approved"})

    with patch(
        "backend.routes.threats.vectors.delete_threat_vector", new=AsyncMock()
    ) as mock_delete:
        resp = await client.patch(
            f"/api/threats/{saved_threat['id']}",
            json={"status": "rejected"},
        )

    assert resp.status_code == 200
    mock_delete.assert_awaited_once_with(saved_threat["id"])


@pytest.mark.asyncio
async def test_patch_threat_mitigated_keeps_its_vector(client, saved_threat):
    """Marking an approved threat mitigated (BB-130) keeps it in the RAG corpus."""
    with patch("backend.routes.threats.vectors.upsert_threat_vector", new=AsyncMock()):
        await client.patch(f"/api/threats/{saved_threat['id']}", json={"status": "approved"})

    with (
        patch("backend.routes.threats.vectors.upsert_threat_vector", new=AsyncMock()),
        patch("backend.routes.threats.vectors.delete_threat_vector", new=AsyncMock()) as delete,
    ):
        resp = await client.patch(
            f"/api/threats/{saved_threat['id']}", json={"status": "mitigated"}
        )

    assert resp.status_code == 200
    assert resp.json()["status"] == "mitigated"
    delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_patch_threat_non_status_update_does_not_touch_vectors(client, saved_threat):
    """Editing fields other than status must not call the embed/delete hooks."""
    with (
        patch("backend.routes.threats.vectors.upsert_threat_vector", new=AsyncMock()) as mock_up,
        patch("backend.routes.threats.vectors.delete_threat_vector", new=AsyncMock()) as mock_del,
    ):
        resp = await client.patch(
            f"/api/threats/{saved_threat['id']}",
            json={"name": "Renamed Threat"},
        )

    assert resp.status_code == 200
    mock_up.assert_not_awaited()
    mock_del.assert_not_awaited()


@pytest.mark.asyncio
async def test_patch_threat_name_and_target(client, saved_threat):
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"name": "Cookie Theft", "target": "Browser"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "Cookie Theft"
    assert data["target"] == "Browser"


@pytest.mark.asyncio
async def test_patch_threat_mitigations(client, saved_threat):
    new_mitigations = ["Rotate tokens", "Short TTL", "IP binding"]
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"mitigations": new_mitigations},
    )
    assert resp.status_code == 200
    assert resp.json()["mitigations"] == new_mitigations


@pytest.mark.asyncio
async def test_patch_threat_dread_scores(client, saved_threat):
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={
            "dread_damage": 8.0,
            "dread_reproducibility": 7.0,
            "dread_exploitability": 6.0,
            "dread_affected_users": 9.0,
            "dread_discoverability": 5.0,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["dread_damage"] == 8.0
    assert data["dread_affected_users"] == 9.0


@pytest.mark.asyncio
async def test_patch_threat_dread_out_of_range(client, saved_threat):
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"dread_damage": 11.0},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_patch_threat_cvss_vector_computes_score_server_side(client, saved_threat):
    """The score/severity in the response come from the server's
    calculator, not anything the client could have sent (UpdateThreatRequest
    has no cvss_score/cvss_severity fields at all)."""
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["cvss_vector"] == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert data["cvss_score"] == pytest.approx(9.8)
    assert data["cvss_severity"] == "critical"


@pytest.mark.asyncio
async def test_patch_threat_cvss_vector_canonicalized(client, saved_threat):
    """A client-supplied vector with a CVSS:3.1/ prefix and out-of-order
    metrics is stored in canonical order, not verbatim."""
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"cvss_vector": "CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"},
    )
    assert resp.status_code == 200
    assert resp.json()["cvss_vector"] == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.mark.asyncio
async def test_patch_threat_cvss_vector_malformed_rejected(client, saved_threat):
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"cvss_vector": "not a vector"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_patch_threat_cvss_vector_explicit_null_clears_it(client, saved_threat):
    """Explicit null is a clear command, distinct from omitting the field
    entirely (the next test) — model_fields_set is what tells them apart."""
    await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    )

    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"cvss_vector": None},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["cvss_vector"] is None
    assert data["cvss_score"] is None
    assert data["cvss_severity"] is None


@pytest.mark.asyncio
async def test_patch_threat_omitted_cvss_vector_leaves_it_unchanged(client, saved_threat):
    await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    )

    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"name": "Renamed, no CVSS field in this body"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["cvss_vector"] == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert data["cvss_score"] == pytest.approx(9.8)


@pytest.mark.asyncio
async def test_patch_threat_invalid_status(client, saved_threat):
    resp = await client.patch(
        f"/api/threats/{saved_threat['id']}",
        json={"status": "invalid_status"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_patch_threat_404(client):
    resp = await client.patch("/api/threats/nonexistent", json={"status": "approved"})
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# DELETE /api/threats/{threat_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_threat_returns_204(client, saved_threat):
    resp = await client.delete(f"/api/threats/{saved_threat['id']}")
    assert resp.status_code == 204

    resp2 = await client.get(f"/api/threats/{saved_threat['id']}")
    assert resp2.status_code == 404


@pytest.mark.asyncio
async def test_delete_threat_removes_vector(client, saved_threat):
    """Deleting a threat cleans up any embedding before the row (and its
    cascading threat_metadata row) disappears — otherwise the vector orphans."""
    with patch(
        "backend.routes.threats.vectors.delete_threat_vector", new=AsyncMock()
    ) as mock_delete:
        resp = await client.delete(f"/api/threats/{saved_threat['id']}")

    assert resp.status_code == 204
    mock_delete.assert_awaited_once_with(saved_threat["id"])


@pytest.mark.asyncio
async def test_delete_threat_404(client):
    resp = await client.delete("/api/threats/nonexistent")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# GET sub-resources (attack-trees, test-cases) — list endpoints only
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_attack_trees_empty(client, saved_threat):
    resp = await client.get(f"/api/threats/{saved_threat['id']}/attack-trees")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_attack_trees_404_on_bad_threat(client):
    resp = await client.get("/api/threats/bad-id/attack-trees")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_list_test_cases_empty(client, saved_threat):
    resp = await client.get(f"/api/threats/{saved_threat['id']}/test-cases")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_test_cases_404_on_bad_threat(client):
    resp = await client.get("/api/threats/bad-id/test-cases")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_list_attack_trees_shows_saved_tree(client, saved_threat, test_db):
    """Attack tree saved directly via CRUD appears in the list endpoint."""
    tree_id = await crud.create_attack_tree(
        threat_id=saved_threat["id"],
        mermaid_source="graph TD\n  A[Attacker] --> B[Steal Cookie]",
    )

    resp = await client.get(f"/api/threats/{saved_threat['id']}/attack-trees")
    assert resp.status_code == 200
    trees = resp.json()
    assert len(trees) == 1
    assert trees[0]["id"] == tree_id
    assert "mermaid_source" in trees[0]


@pytest.mark.asyncio
async def test_list_test_cases_shows_saved_case(client, saved_threat, test_db):
    """Test case saved directly via CRUD appears in the list endpoint."""
    case_id = await crud.create_test_case(
        threat_id=saved_threat["id"],
        gherkin_source="Feature: Session security\n  Scenario: Cookie theft",
    )

    resp = await client.get(f"/api/threats/{saved_threat['id']}/test-cases")
    assert resp.status_code == 200
    cases = resp.json()
    assert len(cases) == 1
    assert cases[0]["id"] == case_id
    assert "gherkin_source" in cases[0]


# ---------------------------------------------------------------------------
# POST generation endpoints — a content-filter refusal is not an outage
# ---------------------------------------------------------------------------


def _refusing_runner(method: str, error: Exception) -> MagicMock:
    runner = MagicMock()
    runner.provider = MagicMock()
    runner.provider.__aenter__ = AsyncMock(return_value=runner.provider)
    runner.provider.__aexit__ = AsyncMock(return_value=False)
    setattr(runner, method, AsyncMock(side_effect=error))
    runner.usage_steps.return_value = ([], 0, False)
    return runner


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "method", "noun"),
    [
        ("attack-tree", "generate_attack_tree_for_threat", "an attack tree"),
        ("test-cases", "generate_test_cases_for_threat", "test cases"),
    ],
)
async def test_generation_route_returns_422_when_the_model_refuses(
    client, saved_threat, path, method, noun
):
    error = ProviderRefusalError(provider="bedrock", message="stopReason='content_filtered'")
    runner = _refusing_runner(method, error)
    with patch("backend.routes.threats._default_runner", return_value=runner):
        resp = await client.post(f"/api/threats/{saved_threat['id']}/{path}")
    assert resp.status_code == 422
    assert resp.json()["detail"] == (
        f"The model's safety filter declined to generate {noun} for this threat. "
        "Try another model, or edit the threat's wording."
    )


@pytest.mark.asyncio
async def test_generation_route_still_returns_503_for_other_provider_errors(client, saved_threat):
    error = ProviderError(provider="bedrock", message="timeout")
    runner = _refusing_runner("generate_attack_tree_for_threat", error)
    with patch("backend.routes.threats._default_runner", return_value=runner):
        resp = await client.post(f"/api/threats/{saved_threat['id']}/attack-tree")
    assert resp.status_code == 503


# ---------------------------------------------------------------------------
# BB-78: Generate adds its usage to the model's usage_summary
# ---------------------------------------------------------------------------


def _step(name: str, tokens: int) -> StepRun:
    return StepRun(
        step=name,
        iteration=0,
        status="completed",
        provider="anthropic",
        model="claude-mock",
        duration_ms=10,
        input_hash="",
        output_hash="",
        usage=[
            ModelUsage(
                provider="anthropic",
                model="claude-mock",
                calls=1,
                input_tokens=tokens,
                output_tokens=0,
                total_tokens=tokens,
            )
        ],
    )


def _generating_runner(method: str, result, steps: list[StepRun], refusals: int = 0):
    runner = _refusing_runner(method, None)
    setattr(runner, method, AsyncMock(return_value=result))
    runner.usage_steps.return_value = (steps, refusals, False)
    return runner


async def _usage(model_id: str) -> dict | None:
    record = await crud.get_threat_model(model_id)
    raw = record.get("usage_summary")
    return json.loads(raw) if isinstance(raw, str) else raw


@pytest.mark.asyncio
async def test_an_attack_tree_adds_its_tokens_to_the_existing_summary(client, saved_threat):
    model_id = saved_threat["model_id"]
    existing = build_run_usage([_step("generate_threats", 1000)]).model_dump()
    await crud.update_threat_model(model_id, usage_summary=json.dumps(existing))
    tree = MagicMock(mermaid_source="graph TD; A-->B")
    runner = _generating_runner(
        "generate_attack_tree_for_threat", tree, [_step("generate_attack_tree", 250)]
    )

    with patch("backend.routes.threats._default_runner", return_value=runner):
        resp = await client.post(f"/api/threats/{saved_threat['id']}/attack-tree")

    assert resp.status_code == 201
    usage = await _usage(model_id)
    assert [s["step"] for s in usage["steps"]] == ["generate_threats", "generate_attack_tree"]
    assert usage["total_tokens"] == 1250


@pytest.mark.asyncio
async def test_a_refused_generation_still_counts_its_tokens_and_refusal(client, saved_threat):
    """A refusal was billed; it raised before anything was recorded."""
    model_id = saved_threat["model_id"]
    runner = _refusing_runner(
        "generate_test_cases_for_threat",
        ProviderRefusalError(provider="bedrock", message="stopReason='content_filtered'"),
    )
    runner.usage_steps.return_value = ([_step("generate_test_cases", 80)], 1, False)

    with patch("backend.routes.threats._default_runner", return_value=runner):
        resp = await client.post(f"/api/threats/{saved_threat['id']}/test-cases")

    assert resp.status_code == 422
    usage = await _usage(model_id)
    assert usage["refusal_count"] == 1
    assert usage["generate_refusal_count"] == 1  # kept by the next run's merge (E3)
    assert usage["total_tokens"] == 80


@pytest.mark.asyncio
async def test_a_model_with_no_summary_gets_one(client, saved_threat):
    model_id = saved_threat["model_id"]
    suite = MagicMock(gherkin_source="Feature: x")
    runner = _generating_runner(
        "generate_test_cases_for_threat", suite, [_step("generate_test_cases", 40)]
    )

    with patch("backend.routes.threats._default_runner", return_value=runner):
        resp = await client.post(f"/api/threats/{saved_threat['id']}/test-cases")

    assert resp.status_code == 201
    usage = await _usage(model_id)
    assert [s["step"] for s in usage["steps"]] == ["generate_test_cases"]


@pytest.mark.asyncio
async def test_nothing_is_recorded_without_steps_or_refusals(client, saved_threat):
    model_id = saved_threat["model_id"]
    tree = MagicMock(mermaid_source="graph TD; A-->B")
    runner = _generating_runner("generate_attack_tree_for_threat", tree, [])

    with patch("backend.routes.threats._default_runner", return_value=runner):
        await client.post(f"/api/threats/{saved_threat['id']}/attack-tree")

    assert await _usage(model_id) is None


@pytest.mark.asyncio
async def test_a_later_run_keeps_the_generate_usage(client, saved_threat):
    """E3: a run's COMPLETE replaced usage_summary, losing Generate's tokens."""
    from backend.pipeline.runner import PipelineEvent, PipelineStep
    from backend.routes.models import _persist_pipeline_event

    model_id = saved_threat["model_id"]
    existing = build_run_usage([_step("generate_threats", 1000)]).model_dump()
    await crud.update_threat_model(model_id, usage_summary=json.dumps(existing))
    tree = MagicMock(mermaid_source="graph TD; A-->B")
    runner = _generating_runner(
        "generate_attack_tree_for_threat", tree, [_step("generate_attack_tree", 250)], refusals=1
    )
    with patch("backend.routes.threats._default_runner", return_value=runner):
        resp = await client.post(f"/api/threats/{saved_threat['id']}/attack-tree")
    assert resp.status_code == 201

    run_usage = build_run_usage([_step("generate_threats", 700)]).model_dump()
    event = PipelineEvent(
        step=PipelineStep.COMPLETE,
        status="completed",
        message="done",
        data={"threats": None, "usage": run_usage},
    )
    await _persist_pipeline_event(model_id, event)
    await _persist_pipeline_event(model_id, event)  # a replay changes nothing

    usage = await _usage(model_id)
    assert [s["step"] for s in usage["steps"]] == ["generate_threats", "generate_attack_tree"]
    assert usage["total_tokens"] == 950
    assert usage["refusal_count"] == 1
