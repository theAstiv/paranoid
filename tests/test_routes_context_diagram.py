"""The context diagram routes and the edited diagram's save (Phase 2 B2, D9)."""

import json
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from backend.auth.dependencies import get_current_user
from backend.db import crud, crud_live_runs
from backend.export.markdown import export_markdown
from backend.export.report_inputs import gather_report_inputs
from backend.image.validation import MAX_MERMAID_SIZE_BYTES
from backend.main import app
from backend.models.enums import Framework
from backend.models.extended import CodeContext, CodeFile, CodeRoute
from backend.pipeline.runner import PipelineConfig, PipelineEvent, PipelineRunner, PipelineStep
from backend.routes.models import _persist_pipeline_event
from tests.mock_provider import MockProvider


EDITED = 'flowchart LR\n    a["Browser"] --> b["API"]\n'


@pytest.fixture
async def client(test_db):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.fixture
async def model_id(test_db):
    mid = await crud.create_threat_model(
        title="Shop",
        description="A browser talks to an API in front of a database.",
        provider="anthropic",
        model="claude-sonnet-4",
    )
    await crud.create_asset(mid, "Asset", "API", "REST")
    await crud.create_asset(mid, "Entity", "Browser", "A customer")
    await crud.create_flow(mid, "data", "Orders", "Browser", "API")
    await crud.create_trust_boundary(mid, "Internet edge", "Browser", "API")
    return mid


def _put(client, model_id, content):
    return client.put(f"/api/models/{model_id}/diagrams/generated", json={"content": content})


def _mermaid_row(name: str, content: str) -> dict:
    return {
        "name": name,
        "kind": "mermaid",
        "content": content,
        "size_bytes": len(content.encode("utf-8")),
    }


# ---------------------------------------------------------------------------
# GET /models/{id}/context-diagram
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_returns_the_generated_diagram_and_no_edit(client, model_id):
    r = await client.get(f"/api/models/{model_id}/context-diagram")

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"].startswith("flowchart LR\n")
    assert '(["Browser"])' in body["source"]
    assert body["edited"] is None
    assert body["route_count"] == 0
    assert "subgraph routes" not in body["source"]


@pytest.mark.asyncio
async def test_get_draws_the_routes_stored_with_the_code_summary(client, model_id):
    routes = [{"method": "GET", "path": f"/items/{i:02d}"} for i in range(20)]
    await crud.update_threat_model(
        model_id,
        code_summary=json.dumps({"tech_stack": [], "routes": routes, "route_count": 40}),
    )

    body = (await client.get(f"/api/models/{model_id}/context-diagram")).json()

    assert body["route_count"] == 40
    assert body["routes_shown"] == 15
    assert "Code entry points: 15 of 40 routes" in body["source"]
    assert "+25 more routes" in body["source"]
    # The browser's boundary lands on the API, so the routes are handled there.
    assert 'routes -->|"handled by"| n1' in body["source"]


@pytest.mark.asyncio
async def test_get_unknown_model_is_404(client, test_db):
    r = await client.get("/api/models/nope/context-diagram")
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# PUT /models/{id}/diagrams/generated
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_put_saves_the_edit_as_an_input_diagram(client, model_id):
    r = await _put(client, model_id, EDITED)

    assert r.status_code == 200, r.text
    assert r.json()["name"] == "generated"
    rows = await crud.list_model_diagrams(model_id)
    assert [(d["name"], d["kind"], d["content"]) for d in rows] == [
        ("generated", "mermaid", EDITED)
    ]
    body = (await client.get(f"/api/models/{model_id}/context-diagram")).json()
    assert body["edited"]["content"] == EDITED


@pytest.mark.asyncio
async def test_put_again_replaces_the_edit_and_keeps_other_diagrams(client, model_id):
    await crud.replace_model_diagrams(model_id, [_mermaid_row("arch", "graph TD\nA-->B")])
    await _put(client, model_id, EDITED)

    r = await _put(client, model_id, "graph TD\nX-->Y")

    assert r.status_code == 200
    rows = await crud.list_model_diagrams(model_id)
    assert [(d["name"], d["content"]) for d in rows] == [
        ("arch", "graph TD\nA-->B"),
        ("generated", "graph TD\nX-->Y"),
    ]
    assert rows[1]["size_bytes"] == len("graph TD\nX-->Y")


@pytest.mark.asyncio
async def test_the_next_reextract_reads_the_saved_edit(client, model_id):
    """The edit is an ordinary stored diagram, so Re-extract's loader picks it up."""
    from backend.routes.models import _load_stored_diagrams_for_reuse

    await _put(client, model_id, EDITED)

    diagrams, skipped = await _load_stored_diagrams_for_reuse(model_id)

    assert skipped == []
    assert [(d.name, d.mermaid_source) for d in diagrams] == [("generated", EDITED)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("Just some prose about the system.", "doesn't look like a Mermaid diagram"),
        ("   \n  ", "empty"),
    ],
)
async def test_put_applies_the_uploaded_mermaid_rules(client, model_id, content, message):
    r = await _put(client, model_id, content)

    assert r.status_code == 422
    assert message in r.json()["detail"]
    assert await crud.list_model_diagrams(model_id) == []


@pytest.mark.asyncio
async def test_put_over_the_per_diagram_size_is_refused(client, model_id):
    # Under the request's character cap, over the byte cap: multi-byte characters.
    content = "graph TD\n" + "é" * (MAX_MERMAID_SIZE_BYTES // 2)

    r = await _put(client, model_id, content)

    assert r.status_code == 422
    assert "too large" in r.json()["detail"]


@pytest.mark.asyncio
async def test_put_respects_the_five_diagram_limit(client, model_id):
    await crud.replace_model_diagrams(
        model_id, [_mermaid_row(f"d{i}", "graph TD\nA-->B") for i in range(5)]
    )

    r = await _put(client, model_id, EDITED)

    assert r.status_code == 422
    assert "limit is 5" in r.json()["detail"]
    assert len(await crud.list_model_diagrams(model_id)) == 5


@pytest.mark.asyncio
async def test_replacing_an_edit_in_a_full_set_is_allowed(client, model_id):
    rows = [_mermaid_row(f"d{i}", "graph TD\nA-->B") for i in range(4)]
    await crud.replace_model_diagrams(model_id, [*rows, _mermaid_row("generated", EDITED)])

    r = await _put(client, model_id, "graph TD\nX-->Y")

    assert r.status_code == 200, r.text
    assert len(await crud.list_model_diagrams(model_id)) == 5


@pytest.mark.asyncio
async def test_put_respects_the_total_mermaid_budget(client, model_id):
    big = "graph TD\n" + "A" * (95 * 1024)
    await crud.replace_model_diagrams(model_id, [_mermaid_row("a", big), _mermaid_row("b", big)])

    r = await _put(client, model_id, "graph TD\n" + "B" * (20 * 1024))

    assert r.status_code == 422
    assert "200KB" in r.json()["detail"]
    assert [d["name"] for d in await crud.list_model_diagrams(model_id)] == ["a", "b"]


@pytest.mark.asyncio
async def test_put_during_a_run_is_refused(client, model_id):
    run_id = await crud_live_runs.claim_run("model", model_id, "extract")

    r = await _put(client, model_id, EDITED)

    assert r.status_code == 409
    assert "extraction" in r.json()["detail"]
    assert await crud.list_model_diagrams(model_id) == []
    await crud_live_runs.finish_run(run_id, "completed")


@pytest.mark.asyncio
async def test_put_unknown_model_is_404(client, test_db):
    r = await _put(client, "nope", EDITED)
    assert r.status_code == 404


async def _as_role(client, model_id, role: str | None, call):
    user = {"id": f"{role}-user", "username": str(role), "is_admin": False, "is_active": True}

    async def _override():
        return user

    app.dependency_overrides[get_current_user] = _override
    try:
        with (
            patch("backend.config.settings.paranoid_require_auth", True),
            patch(
                "backend.db.crud_projects.resolve_project_id_from_model",
                new=AsyncMock(return_value="proj-1"),
            ),
            patch(
                "backend.db.crud_projects.get_user_role_in_project",
                new=AsyncMock(return_value=role),
            ),
        ):
            return await call()
    finally:
        app.dependency_overrides.pop(get_current_user, None)


@pytest.mark.asyncio
async def test_a_viewer_can_read_the_diagram_but_not_save_it(client, model_id):
    get = await _as_role(
        client, model_id, "viewer", lambda: client.get(f"/api/models/{model_id}/context-diagram")
    )
    put = await _as_role(client, model_id, "viewer", lambda: _put(client, model_id, EDITED))

    assert get.status_code == 200
    assert put.status_code == 403
    assert await crud.list_model_diagrams(model_id) == []


@pytest.mark.asyncio
async def test_an_editor_can_save_and_a_stranger_cannot_read(client, model_id):
    put = await _as_role(client, model_id, "editor", lambda: _put(client, model_id, EDITED))
    get = await _as_role(
        client, model_id, None, lambda: client.get(f"/api/models/{model_id}/context-diagram")
    )

    assert put.status_code == 200
    assert get.status_code == 403


# ---------------------------------------------------------------------------
# Routes reach the stored code summary; exports show one context diagram
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_run_saves_its_code_routes_with_the_code_summary(test_db):
    code_context = CodeContext(
        repository="shop",
        files=[CodeFile(path="app.py", content="def login(): ...")],
        routes=[
            CodeRoute(method="POST", path="/login", handler="login", file="app.py", line=3),
            CodeRoute(method="GET", path="/health"),
        ],
    )
    runner = PipelineRunner(
        provider=MockProvider(gap_call_threshold=1),
        config=PipelineConfig(max_iterations=1),
        model_id="m",
    )
    events = [
        e
        async for e in runner.run(
            description="A shop API", framework=Framework.STRIDE, code_context=code_context
        )
    ]
    complete = events[-1]
    assert complete.step == PipelineStep.COMPLETE
    assert [r["path"] for r in complete.data["routes"]] == ["/login", "/health"]

    mid = await crud.create_threat_model(
        title="Shop", description="A shop API", provider="anthropic", model="claude-sonnet-4"
    )
    await _persist_pipeline_event(mid, complete)

    stored = json.loads((await crud.get_threat_model(mid))["code_summary"])
    assert stored["route_count"] == 2
    assert [(r["method"], r["path"]) for r in stored["routes"]] == [
        ("GET", "/health"),
        ("POST", "/login"),
    ]
    assert "tech_stack" in stored  # the summary itself is still there


@pytest.mark.asyncio
async def test_a_complete_event_without_routes_saves_the_summary_unchanged(test_db):
    mid = await crud.create_threat_model(
        title="Shop", description="A shop API", provider="anthropic", model="claude-sonnet-4"
    )
    summary = {"tech_stack": ["python"], "entry_points": []}
    event = PipelineEvent(
        step=PipelineStep.COMPLETE,
        status="completed",
        message="done",
        data={"threats": None, "code_summary": summary, "routes": None},
    )

    await _persist_pipeline_event(mid, event)

    assert json.loads((await crud.get_threat_model(mid))["code_summary"]) == summary


@pytest.mark.asyncio
async def test_reports_show_the_edit_once_instead_of_the_generated_diagram(client, model_id):
    await crud.replace_model_diagrams(model_id, [_mermaid_row("arch", "graph TD\nA-->B")])
    await _put(client, model_id, EDITED)

    report = await gather_report_inputs(await crud.get_threat_model(model_id))
    md = export_markdown(**report)

    assert [d["name"] for d in report["diagrams"]] == ["arch"]
    assert report["edited_context_diagram"] == EDITED
    assert "### Context diagram (edited)" in md
    assert "### Context diagram (generated)" not in md
    assert "### generated" not in md
    assert md.count('a["Browser"] --> b["API"]') == 1


@pytest.mark.asyncio
async def test_json_export_keeps_the_stored_set_and_names_the_edit(client, model_id):
    await _put(client, model_id, EDITED)

    data = (await client.get(f"/api/export/{model_id}?format=json")).json()

    assert [d["name"] for d in data["diagrams"]] == ["generated"]
    assert data["context_diagram_edited"] == EDITED
    assert data["context_diagram"].startswith("flowchart LR\n")
