"""Comment and assignee routes for threat models (Phase 3)."""

import logging
from typing import Annotated

import aiosqlite
from fastapi import APIRouter, Depends, HTTPException, Query

from backend.auth.dependencies import get_current_user, require_role
from backend.db import crud, crud_activity, crud_comments, crud_projects
from backend.models.api import AddAssigneeRequest, CreateCommentRequest, UpdateCommentRequest


logger = logging.getLogger(__name__)

router = APIRouter(tags=["comments"])


# ---------------------------------------------------------------------------
# Comments
# ---------------------------------------------------------------------------


@router.get("/models/{model_id}/comments/counts")
async def get_comment_counts(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> list[dict]:
    return await crud_comments.count_comments_by_entity(model_id)


@router.get("/models/{model_id}/comments")
async def list_comments(
    model_id: str,
    entity_type: str | None = Query(None),
    entity_id: str | None = Query(None),
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> list[dict]:
    return await crud_comments.list_comments(model_id, entity_type, entity_id)


@router.post("/models/{model_id}/comments", status_code=201)
async def create_comment(
    model_id: str,
    body: CreateCommentRequest,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> dict:
    if body.entity_type is not None:
        await _require_valid_entity(model_id, body.entity_type, body.entity_id)

    parent = None
    if body.parent_id is not None:
        parent = await _require_valid_parent(
            model_id, body.parent_id, body.entity_type, body.entity_id
        )

    created = await crud_comments.create_comment(
        threat_model_id=model_id,
        user_id=user["id"],
        body=body.body,
        parent_id=body.parent_id,
        entity_type=body.entity_type,
        entity_id=body.entity_id,
    )
    if created is None:
        raise HTTPException(status_code=404, detail="Threat model not found")

    project_id = await crud_projects.resolve_project_id_from_model(model_id)
    await crud_activity.safe_log_activity(
        project_id=project_id,
        user_id=user["id"],
        entity_type="comment",
        entity_id=created["id"],
        action="created",
        details={"threat_model_id": model_id},
    )
    actor = user.get("display_name") or user.get("username", "Someone")
    on_entity = f" on a {body.entity_type}" if body.entity_type else ""
    reply_to = await _reply_recipient(parent, user["id"], project_id)
    assignees = await crud_comments.list_assignees(model_id)
    # The parent's author gets the reply notice instead of the generic one,
    # never both, even when they're also assigned (BB-65).
    await crud_activity.safe_notify_users(
        {a["user_id"] for a in assignees if a["user_id"] not in (user["id"], reply_to)},
        notification_type="comment_added",
        title=f"{actor} commented{on_entity}",
        entity_type="comment",
        entity_id=created["id"],
    )
    if reply_to is not None:
        await crud_activity.safe_notify_users(
            {reply_to},
            notification_type="comment_reply",
            title=f"{actor} replied to your comment{on_entity}",
            entity_type="comment",
            entity_id=created["id"],
        )
    return created


@router.patch("/comments/{comment_id}")
async def update_comment(
    comment_id: str,
    body: UpdateCommentRequest,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("viewer", "comment_id", "comment")),
) -> dict:
    comment = await crud_comments.get_comment(comment_id)
    if comment is None:
        raise HTTPException(status_code=404, detail="Comment not found")
    _require_author(comment, user)

    updated = await crud_comments.update_comment(comment_id, body.body)
    if updated is None:
        raise HTTPException(status_code=404, detail="Comment not found")
    return updated


@router.delete("/comments/{comment_id}", status_code=204)
async def delete_comment(
    comment_id: str,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("viewer", "comment_id", "comment")),
) -> None:
    comment = await crud_comments.get_comment(comment_id)
    if comment is None:
        raise HTTPException(status_code=404, detail="Comment not found")
    await _require_author_or_moderator(comment, user)
    project_id = await crud_projects.resolve_project_id_from_comment(comment_id)
    await crud_comments.delete_comment(comment_id)
    await crud_activity.safe_log_activity(
        project_id=project_id,
        user_id=user["id"],
        entity_type="comment",
        entity_id=comment_id,
        action="deleted",
        details={"threat_model_id": comment.get("threat_model_id")},
    )


# ---------------------------------------------------------------------------
# Assignees
# ---------------------------------------------------------------------------


@router.get("/models/{model_id}/assignees")
async def list_assignees(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> list[dict]:
    return await crud_comments.list_assignees(model_id)


@router.post("/models/{model_id}/assignees", status_code=201)
async def add_assignee(
    model_id: str,
    body: AddAssigneeRequest,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> dict:
    await _require_project_member(model_id, body.user_id)

    assignee = await crud_comments.add_assignee(model_id, body.user_id, user["id"])
    if assignee is None:
        raise HTTPException(status_code=404, detail="User not found")

    project_id = await crud_projects.resolve_project_id_from_model(model_id)
    await crud_activity.safe_log_activity(
        project_id=project_id,
        user_id=user["id"],
        entity_type="model",
        entity_id=model_id,
        action="assignee_added",
        details={"assignee_id": body.user_id},
    )
    if body.user_id != user["id"]:
        await crud_activity.safe_notify_users(
            {body.user_id},
            notification_type="assigned",
            title=f"You were assigned to a threat model by {user.get('display_name') or user.get('username', 'a teammate')}",
            entity_type="model",
            entity_id=model_id,
        )
    return assignee


@router.delete("/models/{model_id}/assignees/{user_id}", status_code=204)
async def remove_assignee(
    model_id: str,
    user_id: str,
    actor: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> None:
    await crud_comments.remove_assignee(model_id, user_id)
    project_id = await crud_projects.resolve_project_id_from_model(model_id)
    await crud_activity.safe_log_activity(
        project_id=project_id,
        user_id=actor["id"],
        entity_type="model",
        entity_id=model_id,
        action="assignee_removed",
        details={"assignee_id": user_id},
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _require_author(comment: dict, user: dict) -> None:
    if user.get("is_admin"):
        return
    if comment.get("user_id") != user.get("id"):
        raise HTTPException(status_code=403, detail="Only the comment author may edit this comment")


async def _require_valid_entity(
    model_id: str,
    entity_type: str,
    entity_id: str,
) -> None:
    lookup = {"threat": crud.get_threat, "asset": crud.get_asset, "flow": crud.get_flow}
    getter = lookup.get(entity_type)
    if getter is None:
        raise HTTPException(status_code=422, detail=f"Invalid entity_type: {entity_type}")
    entity = await getter(entity_id)
    if entity is None or entity.get("model_id") != model_id:
        raise HTTPException(
            status_code=422,
            detail=f"{entity_type} {entity_id} not found in this model",
        )


async def _reply_recipient(
    parent: dict | None, actor_id: str, project_id: str | None
) -> str | None:
    """Who a reply should notify: the parent comment's author, unless that's the
    replier, the author's account is gone, or (with auth on) they have left the
    project and can no longer open the thread."""
    if parent is None:
        return None
    author_id = parent.get("user_id")
    if not author_id or author_id == actor_id:
        return None

    from backend.config import settings

    if settings.paranoid_require_auth and project_id is not None:
        # Best-effort like the notification itself: the comment is already saved.
        try:
            role = await crud_projects.get_user_role_in_project(project_id, author_id)
        except aiosqlite.Error:
            logger.warning("Failed to check the replied-to author's membership", exc_info=True)
            return None
        if role is None:
            return None
    return author_id


async def _require_valid_parent(
    model_id: str,
    parent_id: str,
    entity_type: str | None = None,
    entity_id: str | None = None,
) -> dict:
    parent = await crud_comments.get_comment(parent_id)
    if parent is None or parent["threat_model_id"] != model_id:
        raise HTTPException(
            status_code=422,
            detail="parent_id must reference a comment in the same threat model",
        )
    if parent.get("parent_id") is not None:
        raise HTTPException(
            status_code=422,
            detail="Cannot reply to a reply — only one level of nesting is supported",
        )
    if parent.get("entity_type") != entity_type or parent.get("entity_id") != entity_id:
        raise HTTPException(
            status_code=422,
            detail="Replies must belong to the same entity as the parent comment",
        )
    return parent


async def _require_project_member(model_id: str, user_id: str) -> None:
    from backend.config import settings

    if not settings.paranoid_require_auth:
        return

    project_id = await crud_projects.resolve_project_id_from_model(model_id)
    role = await crud_projects.get_user_role_in_project(project_id, user_id)
    if role is None:
        raise HTTPException(status_code=404, detail="User is not a member of this project")


async def _require_author_or_moderator(comment: dict, user: dict) -> None:
    if user.get("is_admin"):
        return
    if comment.get("user_id") == user.get("id"):
        return

    from backend.config import settings

    if not settings.paranoid_require_auth:
        return

    project_id = await crud_projects.resolve_project_id_from_comment(comment["id"])
    role = await crud_projects.get_user_role_in_project(project_id, user["id"])
    role_order = crud_projects.ROLE_ORDER
    if role is None or role_order.get(role, 0) < role_order.get("editor", 0):
        raise HTTPException(
            status_code=403,
            detail="Only the author or an editor may delete this comment",
        )
