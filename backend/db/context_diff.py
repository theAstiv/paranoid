"""Diff two versions' context: assets, data flows and trust boundaries.

A row is matched first by the identity the pipeline generated it with
(generated_key, migration 0016), so an asset the user renamed between two
versions is "renamed" rather than one removed and one added. Rows left over
are matched by their current key: an asset's name, a flow's or boundary's
"source → target". Both comparisons ignore case and whitespace.

A matched pair whose current key differs (exactly) was renamed; one whose
other fields differ changed. Pure functions over snapshot rows.
"""

from collections.abc import Callable
from typing import Any

from backend.db.kept_context import endpoint_key, normalize_key
from backend.models.extended import ModelSnapshot


# Fields beyond the key whose change makes a matched pair "changed".
_COMPARED_FIELDS: dict[str, tuple[str, ...]] = {
    "assets": ("type", "description"),
    "flows": ("flow_description",),
    "trust_boundaries": ("purpose",),
}


def _current_key(kind: str, row: dict[str, Any]) -> str:
    if kind == "assets":
        return row.get("name") or ""
    return endpoint_key(row.get("source_entity") or "", row.get("target_entity") or "")


def _match(
    base: list[dict[str, Any]],
    head: list[dict[str, Any]],
    key: Callable[[dict[str, Any]], str | None],
    used_base: set[int],
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], list[dict[str, Any]]]:
    """Pair head rows with unused base rows of equal key; returns (pairs, unmatched head)."""
    by_key: dict[str, list[int]] = {}
    for i, row in enumerate(base):
        k = normalize_key(key(row))
        if k and i not in used_base:
            by_key.setdefault(k, []).append(i)
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    unmatched: list[dict[str, Any]] = []
    for row in head:
        candidates = by_key.get(normalize_key(key(row)), [])
        idx = next((i for i in candidates if i not in used_base), None)
        if idx is None:
            unmatched.append(row)
            continue
        used_base.add(idx)
        pairs.append((base[idx], row))
    return pairs, unmatched


def diff_rows(kind: str, base: list[dict[str, Any]], head: list[dict[str, Any]]) -> dict[str, Any]:
    """Added / removed / renamed / changed rows of one context kind, and the unchanged count."""
    used_base: set[int] = set()
    by_generated, rest = _match(base, head, lambda r: r.get("generated_key"), used_base)
    by_current, added = _match(base, rest, lambda r: _current_key(kind, r), used_base)

    renamed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged = 0
    for old, new in by_generated + by_current:
        pair = {"base": old, "head": new}
        if _current_key(kind, old).strip() != _current_key(kind, new).strip():
            renamed.append(pair)
        elif any((old.get(f) or "") != (new.get(f) or "") for f in _COMPARED_FIELDS[kind]):
            changed.append(pair)
        else:
            unchanged += 1
    return {
        "added": added,
        "removed": [row for i, row in enumerate(base) if i not in used_base],
        "renamed": renamed,
        "changed": changed,
        "unchanged": unchanged,
    }


def compare_context(base: ModelSnapshot, head: ModelSnapshot) -> dict[str, Any]:
    """The context diff of two snapshots, per kind."""
    return {
        "assets": diff_rows("assets", base.assets, head.assets),
        "flows": diff_rows("flows", base.flows, head.flows),
        "trust_boundaries": diff_rows(
            "trust_boundaries", base.trust_boundaries, head.trust_boundaries
        ),
    }
