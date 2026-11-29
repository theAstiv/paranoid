"""Tests for /api/models/{id}/comments, /api/comments/*, and /api/models/{id}/assignees (Phase 3).

Mocks at the usage site (backend.routes.comments.*) so inner dependencies do
not require a real database. The PARANOID_REQUIRE_AUTH=false default makes
get_current_user return the synthetic _ANON_ADMIN user, which is is_admin=True
— giving full access in all anon-mode tests.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from backend.main import app


_ANON_ADMIN_ID = "00000000-0000-0000-0000-000000000001"

_COMMENT_BY_ADMIN = {
    "id": "comment-uuid-1",
    "threat_model_id": "model-uuid-1",
    "user_id": _ANON_ADMIN_ID,
    "parent_id": None,
    "body": "Looks good to me.",
    "entity_type": None,
    "entity_id": None,
    "created_at": "2026-01-01T00:00:00",
    "updated_at": "2026-01-01T00:00:00",
    "username": "admin",
    "display_name": "Administrator",
}

_ENTITY_COMMENT = {
    **_COMMENT_BY_ADMIN,
    "id": "comment-entity-1",
    "entity_type": "threat",
    "entity_id": "threat-uuid-1",
}

_COMMENT_BY_OTHER = {
    **_COMMENT_BY_ADMIN,
    "id": "comment-uuid-2",
    "user_id": "other-user-uuid",
    "username": "alice",
    "display_name": "Alice",
}

_ASSIGNEE = {
    "id": "assignee-uuid-1",
    "threat_model_id": "model-uuid-1",
    "user_id": "other-user-uuid",
    "assigned_by": _ANON_ADMIN_ID,
    "created_at": "2026-01-01T00:00:00",
    "username": "alice",
    "email": "alice@test.local",
    "display_name": "Alice",
}


@pytest.fixture
async def client(test_db):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


# ---------------------------------------------------------------------------
# GET /api/models/{model_id}/comments
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_comments_returns_200(client):
    with patch(
        "backend.routes.comments.crud_comments.list_comments",
        new=AsyncMock(return_value=[_COMMENT_BY_ADMIN]),
    ):
        res = await client.get("/api/models/model-uuid-1/comments")
    assert res.status_code == 200
    assert res.json()[0]["body"] == "Looks good to me."


# ---------------------------------------------------------------------------
# POST /api/models/{model_id}/comments
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_comment_returns_201(client):
    with patch(
        "backend.routes.comments.crud_comments.create_comment",
        new=AsyncMock(return_value=_COMMENT_BY_ADMIN),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments", json={"body": "Looks good to me."}
        )
    assert res.status_code == 201
    assert res.json()["user_id"] == _ANON_ADMIN_ID


@pytest.mark.asyncio
async def test_create_comment_blank_body_returns_422(client):
    res = await client.post("/api/models/model-uuid-1/comments", json={"body": ""})
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_create_comment_returns_404_when_model_deleted_concurrently(client):
    """create_comment CRUD returning None (TOCTOU) must not surface as a 500."""
    with patch(
        "backend.routes.comments.crud_comments.create_comment",
        new=AsyncMock(return_value=None),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments", json={"body": "Looks good to me."}
        )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_create_reply_with_parent_in_other_model_returns_422(client):
    """parent_id must reference a comment belonging to the same threat model."""
    parent_in_other_model = {
        **_COMMENT_BY_ADMIN,
        "id": "comment-other-model",
        "threat_model_id": "model-uuid-2",
    }
    with patch(
        "backend.routes.comments.crud_comments.get_comment",
        new=AsyncMock(return_value=parent_in_other_model),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Stitched reply", "parent_id": "comment-other-model"},
        )
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_create_reply_to_a_reply_returns_422(client):
    """Only one level of nesting is supported — replying to a reply is rejected."""
    reply_comment = {**_COMMENT_BY_ADMIN, "id": "comment-is-a-reply", "parent_id": "comment-root"}
    with patch(
        "backend.routes.comments.crud_comments.get_comment",
        new=AsyncMock(return_value=reply_comment),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Reply to a reply", "parent_id": "comment-is-a-reply"},
        )
    assert res.status_code == 422


# ---------------------------------------------------------------------------
# PATCH /api/comments/{comment_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_update_comment_by_author_returns_200(client):
    updated = {**_COMMENT_BY_ADMIN, "body": "Edited."}
    with (
        patch(
            "backend.routes.comments.crud_comments.get_comment",
            new=AsyncMock(return_value=_COMMENT_BY_ADMIN),
        ),
        patch(
            "backend.routes.comments.crud_comments.update_comment",
            new=AsyncMock(return_value=updated),
        ),
    ):
        res = await client.patch("/api/comments/comment-uuid-1", json={"body": "Edited."})
    assert res.status_code == 200
    assert res.json()["body"] == "Edited."


@pytest.mark.asyncio
async def test_update_comment_not_found_returns_404(client):
    with patch(
        "backend.routes.comments.crud_comments.get_comment", new=AsyncMock(return_value=None)
    ):
        res = await client.patch("/api/comments/nonexistent", json={"body": "Edited."})
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_update_comment_returns_404_when_deleted_concurrently(client):
    """update_comment CRUD returning None (TOCTOU) must not surface as a 500."""
    with (
        patch(
            "backend.routes.comments.crud_comments.get_comment",
            new=AsyncMock(return_value=_COMMENT_BY_ADMIN),
        ),
        patch(
            "backend.routes.comments.crud_comments.update_comment",
            new=AsyncMock(return_value=None),
        ),
    ):
        res = await client.patch("/api/comments/comment-uuid-1", json={"body": "Edited."})
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_update_comment_non_author_returns_403(client):
    """A non-admin user who did not author the comment cannot edit it."""
    from backend.auth.dependencies import get_current_user as _gcu

    non_author = {
        "id": "stranger-uuid",
        "username": "stranger",
        "email": "stranger@test.local",
        "is_admin": False,
        "is_active": True,
        "display_name": "Stranger",
    }

    async def _non_author_user():
        return non_author

    app.dependency_overrides[_gcu] = _non_author_user
    try:
        with patch(
            "backend.routes.comments.crud_comments.get_comment",
            new=AsyncMock(return_value=_COMMENT_BY_ADMIN),  # authored by admin, not stranger
        ):
            res = await client.patch("/api/comments/comment-uuid-1", json={"body": "Hack"})
    finally:
        app.dependency_overrides.pop(_gcu, None)

    assert res.status_code == 403


# ---------------------------------------------------------------------------
# DELETE /api/comments/{comment_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_comment_by_author_returns_204(client):
    with (
        patch(
            "backend.routes.comments.crud_comments.get_comment",
            new=AsyncMock(return_value=_COMMENT_BY_ADMIN),
        ),
        patch(
            "backend.routes.comments.crud_comments.delete_comment",
            new=AsyncMock(return_value=None),
        ),
    ):
        res = await client.delete("/api/comments/comment-uuid-1")
    assert res.status_code == 204


@pytest.mark.asyncio
async def test_delete_comment_not_found_returns_404(client):
    with patch(
        "backend.routes.comments.crud_comments.get_comment", new=AsyncMock(return_value=None)
    ):
        res = await client.delete("/api/comments/nonexistent")
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_delete_comment_by_editor_returns_204_when_auth_enabled(client):
    """A non-author with editor+ role in the project may moderate-delete."""
    from backend.auth.dependencies import get_current_user as _gcu

    editor_user = {
        "id": "editor-user-uuid",
        "username": "editor",
        "email": "editor@test.local",
        "is_admin": False,
        "is_active": True,
        "display_name": "Editor",
    }

    async def _editor_user():
        return editor_user

    app.dependency_overrides[_gcu] = _editor_user
    try:
        with (
            patch(
                "backend.routes.comments.crud_comments.get_comment",
                new=AsyncMock(return_value=_COMMENT_BY_OTHER),  # authored by alice, not editor
            ),
            patch(
                "backend.routes.comments.crud_comments.delete_comment",
                new=AsyncMock(return_value=None),
            ),
            patch(
                "backend.db.crud_projects.resolve_project_id_from_comment",
                new=AsyncMock(return_value="proj-uuid-1"),
            ),
            patch(
                "backend.db.crud_projects.get_user_role_in_project",
                new=AsyncMock(return_value="editor"),
            ),
            patch("backend.config.settings") as mock_settings,
        ):
            mock_settings.paranoid_require_auth = True
            res = await client.delete("/api/comments/comment-uuid-2")
    finally:
        app.dependency_overrides.pop(_gcu, None)

    assert res.status_code == 204


@pytest.mark.asyncio
async def test_delete_comment_by_plain_member_returns_403_when_auth_enabled(client):
    """A non-author viewer-role member cannot moderate-delete someone else's comment."""
    from backend.auth.dependencies import get_current_user as _gcu

    viewer_user = {
        "id": "viewer-user-uuid",
        "username": "viewer",
        "email": "viewer@test.local",
        "is_admin": False,
        "is_active": True,
        "display_name": "Viewer",
    }

    async def _viewer_user():
        return viewer_user

    app.dependency_overrides[_gcu] = _viewer_user
    try:
        with (
            patch(
                "backend.routes.comments.crud_comments.get_comment",
                new=AsyncMock(return_value=_COMMENT_BY_OTHER),  # authored by alice, not viewer
            ),
            patch(
                "backend.db.crud_projects.resolve_project_id_from_comment",
                new=AsyncMock(return_value="proj-uuid-1"),
            ),
            patch(
                "backend.db.crud_projects.get_user_role_in_project",
                new=AsyncMock(return_value="viewer"),
            ),
            patch("backend.config.settings") as mock_settings,
        ):
            mock_settings.paranoid_require_auth = True
            res = await client.delete("/api/comments/comment-uuid-2")
    finally:
        app.dependency_overrides.pop(_gcu, None)

    assert res.status_code == 403


# ---------------------------------------------------------------------------
# GET /api/models/{model_id}/assignees
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_assignees_returns_200(client):
    with patch(
        "backend.routes.comments.crud_comments.list_assignees",
        new=AsyncMock(return_value=[_ASSIGNEE]),
    ):
        res = await client.get("/api/models/model-uuid-1/assignees")
    assert res.status_code == 200
    assert res.json()[0]["username"] == "alice"


# ---------------------------------------------------------------------------
# POST /api/models/{model_id}/assignees
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_add_assignee_returns_201(client):
    with patch(
        "backend.routes.comments.crud_comments.add_assignee",
        new=AsyncMock(return_value=_ASSIGNEE),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/assignees", json={"user_id": "other-user-uuid"}
        )
    assert res.status_code == 201
    assert res.json()["user_id"] == "other-user-uuid"


@pytest.mark.asyncio
async def test_add_assignee_missing_user_id_returns_422(client):
    res = await client.post("/api/models/model-uuid-1/assignees", json={})
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_add_assignee_nonexistent_user_returns_404(client):
    """add_assignee CRUD returning None (FK violation on a bogus user_id) must not 500."""
    with patch(
        "backend.routes.comments.crud_comments.add_assignee",
        new=AsyncMock(return_value=None),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/assignees", json={"user_id": "does-not-exist"}
        )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_add_assignee_non_project_member_returns_404_when_auth_enabled(client):
    """The target user_id must be a member of the model's project."""
    from backend.auth.dependencies import get_current_user as _gcu

    editor_user = {
        "id": "editor-user-uuid",
        "username": "editor",
        "email": "editor@test.local",
        "is_admin": False,
        "is_active": True,
        "display_name": "Editor",
    }

    async def _editor_user():
        return editor_user

    app.dependency_overrides[_gcu] = _editor_user
    try:
        with (
            patch(
                "backend.db.crud_projects.resolve_project_id_from_model",
                new=AsyncMock(return_value="proj-uuid-1"),
            ),
            patch(
                "backend.db.crud_projects.get_user_role_in_project",
                # First call (require_role, for the requester) → editor; second call
                # (_require_project_member, for the target user_id) → not a member.
                new=AsyncMock(side_effect=["editor", None]),
            ),
            patch("backend.config.settings") as mock_settings,
        ):
            mock_settings.paranoid_require_auth = True
            res = await client.post(
                "/api/models/model-uuid-1/assignees", json={"user_id": "not-a-member-uuid"}
            )
    finally:
        app.dependency_overrides.pop(_gcu, None)

    assert res.status_code == 404


@pytest.mark.asyncio
async def test_add_assignee_viewer_returns_403_when_auth_enabled(client):
    """Viewer role cannot assign users to a threat model (owner/editor only)."""
    from backend.auth.dependencies import get_current_user as _gcu

    viewer_user = {
        "id": "viewer-user-uuid",
        "username": "viewer",
        "email": "viewer@test.local",
        "is_admin": False,
        "is_active": True,
        "display_name": "Viewer",
    }

    async def _viewer_user():
        return viewer_user

    app.dependency_overrides[_gcu] = _viewer_user
    try:
        with (
            patch(
                "backend.db.crud_projects.resolve_project_id_from_model",
                new=AsyncMock(return_value="proj-uuid-1"),
            ),
            patch(
                "backend.db.crud_projects.get_user_role_in_project",
                new=AsyncMock(return_value="viewer"),
            ),
            patch("backend.config.settings") as mock_settings,
        ):
            mock_settings.paranoid_require_auth = True
            res = await client.post(
                "/api/models/model-uuid-1/assignees", json={"user_id": "other-user-uuid"}
            )
    finally:
        app.dependency_overrides.pop(_gcu, None)

    assert res.status_code == 403


# ---------------------------------------------------------------------------
# DELETE /api/models/{model_id}/assignees/{user_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_remove_assignee_returns_204(client):
    with patch(
        "backend.routes.comments.crud_comments.remove_assignee",
        new=AsyncMock(return_value=None),
    ):
        res = await client.delete("/api/models/model-uuid-1/assignees/other-user-uuid")
    assert res.status_code == 204


# ---------------------------------------------------------------------------
# Entity-level comments
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_entity_comment_returns_201(client):
    threat = {"id": "threat-uuid-1", "model_id": "model-uuid-1"}
    with (
        patch("backend.routes.comments.crud.get_threat", new=AsyncMock(return_value=threat)),
        patch(
            "backend.routes.comments.crud_comments.create_comment",
            new=AsyncMock(return_value=_ENTITY_COMMENT),
        ),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Entity comment", "entity_type": "threat", "entity_id": "threat-uuid-1"},
        )
    assert res.status_code == 201
    assert res.json()["entity_type"] == "threat"


@pytest.mark.asyncio
async def test_create_comment_entity_type_without_id_returns_422(client):
    res = await client.post(
        "/api/models/model-uuid-1/comments",
        json={"body": "Bad", "entity_type": "threat"},
    )
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_create_comment_nonexistent_entity_returns_422(client):
    with patch("backend.routes.comments.crud.get_threat", new=AsyncMock(return_value=None)):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Orphan", "entity_type": "threat", "entity_id": "no-such-threat"},
        )
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_create_comment_entity_in_wrong_model_returns_422(client):
    threat_other = {"id": "threat-uuid-1", "model_id": "model-uuid-OTHER"}
    with patch("backend.routes.comments.crud.get_threat", new=AsyncMock(return_value=threat_other)):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Wrong model", "entity_type": "threat", "entity_id": "threat-uuid-1"},
        )
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_list_comments_with_entity_filter(client):
    with patch(
        "backend.routes.comments.crud_comments.list_comments",
        new=AsyncMock(return_value=[_ENTITY_COMMENT]),
    ) as mock_list:
        res = await client.get(
            "/api/models/model-uuid-1/comments?entity_type=threat&entity_id=threat-uuid-1"
        )
    assert res.status_code == 200
    mock_list.assert_called_once_with("model-uuid-1", "threat", "threat-uuid-1")


@pytest.mark.asyncio
async def test_list_comments_without_filter_returns_all(client):
    with patch(
        "backend.routes.comments.crud_comments.list_comments",
        new=AsyncMock(return_value=[_COMMENT_BY_ADMIN]),
    ) as mock_list:
        res = await client.get("/api/models/model-uuid-1/comments")
    assert res.status_code == 200
    mock_list.assert_called_once_with("model-uuid-1", None, None)


@pytest.mark.asyncio
async def test_get_comment_counts_returns_200(client):
    counts = [{"entity_type": "threat", "entity_id": "t1", "count": 3}]
    with patch(
        "backend.routes.comments.crud_comments.count_comments_by_entity",
        new=AsyncMock(return_value=counts),
    ):
        res = await client.get("/api/models/model-uuid-1/comments/counts")
    assert res.status_code == 200
    assert res.json()[0]["count"] == 3


@pytest.mark.asyncio
async def test_reply_mismatched_entity_scope_returns_422(client):
    parent_model_level = {**_COMMENT_BY_ADMIN, "entity_type": None, "entity_id": None}
    threat = {"id": "threat-uuid-1", "model_id": "model-uuid-1"}
    with (
        patch("backend.routes.comments.crud.get_threat", new=AsyncMock(return_value=threat)),
        patch(
            "backend.routes.comments.crud_comments.get_comment",
            new=AsyncMock(return_value=parent_model_level),
        ),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={
                "body": "Cross-scope reply",
                "parent_id": "comment-uuid-1",
                "entity_type": "threat",
                "entity_id": "threat-uuid-1",
            },
        )
    assert res.status_code == 422
    assert "same entity" in res.json()["detail"]


@pytest.mark.asyncio
async def test_reply_model_level_to_model_level_succeeds(client):
    parent_model_level = {**_COMMENT_BY_ADMIN, "entity_type": None, "entity_id": None}
    with (
        patch(
            "backend.routes.comments.crud_comments.get_comment",
            new=AsyncMock(return_value=parent_model_level),
        ),
        patch(
            "backend.routes.comments.crud_comments.create_comment",
            new=AsyncMock(return_value=_COMMENT_BY_ADMIN),
        ),
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Reply", "parent_id": "comment-uuid-1"},
        )
    assert res.status_code == 201


# ---------------------------------------------------------------------------
# Reply notifications (BB-65)
# ---------------------------------------------------------------------------

_REPLY_BY_ADMIN = {**_COMMENT_BY_ADMIN, "id": "reply-uuid-1", "parent_id": "comment-uuid-2"}


async def _post_reply(client, parent: dict, assignees: list[dict]) -> list:
    """Post a reply to ``parent``; return the safe_notify_users calls as
    (user_ids, notification_type, title) tuples."""
    with (
        patch(
            "backend.routes.comments.crud_comments.get_comment", new=AsyncMock(return_value=parent)
        ),
        patch(
            "backend.routes.comments.crud_comments.create_comment",
            new=AsyncMock(return_value=_REPLY_BY_ADMIN),
        ),
        patch(
            "backend.routes.comments.crud_comments.list_assignees",
            new=AsyncMock(return_value=assignees),
        ),
        patch("backend.routes.comments.crud_activity.safe_notify_users", new=AsyncMock()) as notify,
    ):
        res = await client.post(
            "/api/models/model-uuid-1/comments",
            json={"body": "Agreed", "parent_id": parent["id"]},
        )
    assert res.status_code == 201
    return [
        (set(c.args[0]), c.kwargs["notification_type"], c.kwargs["title"])
        for c in notify.await_args_list
    ]


def _recipients(calls: list, notification_type: str) -> set:
    return set().union(*(ids for ids, kind, _ in calls if kind == notification_type))


@pytest.mark.asyncio
async def test_reply_notifies_the_parent_comments_author(client):
    calls = await _post_reply(client, _COMMENT_BY_OTHER, assignees=[])
    assert _recipients(calls, "comment_reply") == {"other-user-uuid"}
    reply_titles = [title for _, kind, title in calls if kind == "comment_reply"]
    assert reply_titles == ["Administrator replied to your comment"]


@pytest.mark.asyncio
async def test_reply_to_your_own_comment_notifies_nobody_about_a_reply(client):
    calls = await _post_reply(client, _COMMENT_BY_ADMIN, assignees=[])
    assert _recipients(calls, "comment_reply") == set()


@pytest.mark.asyncio
async def test_parent_author_who_is_also_assigned_gets_one_notification(client):
    other_assignee = {**_ASSIGNEE, "id": "assignee-uuid-2", "user_id": "bob-uuid"}
    calls = await _post_reply(client, _COMMENT_BY_OTHER, assignees=[_ASSIGNEE, other_assignee])
    assert _recipients(calls, "comment_reply") == {"other-user-uuid"}
    assert _recipients(calls, "comment_added") == {"bob-uuid"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("author_role", "expected"), [(None, set()), ("viewer", {"other-user-uuid"})]
)
async def test_reply_with_auth_enabled_notifies_the_author_only_while_a_member(
    client, author_role, expected
):
    from backend.auth.dependencies import get_current_user as _gcu

    admin = {
        "id": _ANON_ADMIN_ID,
        "username": "admin",
        "is_admin": True,
        "is_active": True,
        "display_name": "Administrator",
    }

    async def _admin_user():
        return admin

    app.dependency_overrides[_gcu] = _admin_user
    try:
        with (
            patch("backend.config.settings.paranoid_require_auth", True),
            patch(
                "backend.routes.comments.crud_projects.resolve_project_id_from_model",
                new=AsyncMock(return_value="proj-1"),
            ),
            patch(
                "backend.routes.comments.crud_projects.get_user_role_in_project",
                new=AsyncMock(return_value=author_role),
            ),
        ):
            calls = await _post_reply(client, _COMMENT_BY_OTHER, assignees=[])
    finally:
        app.dependency_overrides.pop(_gcu, None)
    assert _recipients(calls, "comment_reply") == expected
