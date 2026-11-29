"""Cross-version diff over a canned pair of snapshots (Phase 2 A4).

compare_snapshots = compare_threat_lists for the threats + compare_context for
assets, flows and trust boundaries. Embeddings are faked so fastembed isn't
needed.
"""

from unittest.mock import patch

from backend.db.context_diff import diff_rows
from backend.db.crud_diff import compare_snapshots, compare_threat_lists
from backend.models.extended import ModelSnapshot


def _threat(name: str, description: str, dread: float = 6.0, category: str = "Tampering") -> dict:
    return {
        "name": name,
        "target": "DB",
        "description": description,
        "dread_score": dread,
        "stride_category": category,
        "status": "approved",
        "mitigations": ["a", "b"],
    }


def _asset(name: str, generated_key: str | None, description: str = "d") -> dict:
    return {
        "name": name,
        "type": "datastore",
        "description": description,
        "generated_key": generated_key,
    }


def _flow(source: str, target: str, generated_key: str | None, description: str = "f") -> dict:
    return {
        "source_entity": source,
        "target_entity": target,
        "flow_description": description,
        "generated_key": generated_key,
    }


def _changes(part: dict) -> list:
    return part["added"] + part["removed"] + part["renamed"] + part["changed"]


# One-hot embeddings keyed on the threat text, so "same text" means similarity 1.0
# and different texts are orthogonal.
_VOCAB: dict[str, int] = {}


def _embed(text: str) -> list[float]:
    idx = _VOCAB.setdefault(text, len(_VOCAB))
    vec = [0.0] * 64
    vec[idx % 64] = 1.0
    return vec


BASE = ModelSnapshot(
    threats=[
        _threat("SQLi", "An attacker injects SQL through the login form"),
        _threat("Session theft", "Cookies are stolen over plain HTTP", dread=5.0),
        _threat("Old threat", "A threat the re-run no longer finds"),
    ],
    assets=[
        _asset("DB", "DB"),
        _asset("Cache", "Cache"),
        _asset("Queue", "Queue", description="old"),
        _asset("Legacy", "Legacy"),
    ],
    flows=[_flow("API", "DB", "API → DB"), _flow("API", "Legacy", "API → Legacy")],
    trust_boundaries=[_flow("Internet", "API", "Internet → API")],
)

HEAD = ModelSnapshot(
    threats=[
        _threat("SQLi", "An attacker injects SQL through the login form"),
        _threat("Session theft", "Cookies are stolen over plain HTTP", dread=8.0),
        _threat("New threat", "Something the first run missed entirely"),
    ],
    assets=[
        _asset("Postgres", "DB"),  # the user renamed DB
        _asset("cache", "Cache"),  # case only: still a rename of the displayed name
        _asset("Queue", "Queue", description="new"),
        _asset("Audit log", None),  # user-added
    ],
    flows=[_flow("API", "Postgres", "API → DB")],
    trust_boundaries=[_flow("Internet", "API", "Internet → API")],
)


def test_a_canned_pair_classifies_threats_and_context():
    with patch("backend.db.crud_diff.embed_text", side_effect=_embed):
        diff = compare_snapshots(BASE, HEAD)

    assert diff["summary"] == {
        "base_count": 3,
        "head_count": 3,
        "added": 1,
        "removed": 1,
        "changed": 1,
        "unchanged": 1,
    }
    by_status = {e["status"]: e for e in diff["threats"] if e["status"] != "unchanged"}
    assert by_status["added"]["head"]["name"] == "New threat"
    assert by_status["removed"]["base"]["name"] == "Old threat"
    assert by_status["changed"]["dread_delta"] == 3.0

    assets = diff["context"]["assets"]
    assert [a["name"] for a in assets["added"]] == ["Audit log"]
    assert [a["name"] for a in assets["removed"]] == ["Legacy"]
    assert [(p["base"]["name"], p["head"]["name"]) for p in assets["renamed"]] == [
        ("DB", "Postgres"),
        ("Cache", "cache"),
    ]
    assert [p["head"]["description"] for p in assets["changed"]] == ["new"]
    assert assets["unchanged"] == 0

    flows = diff["context"]["flows"]
    assert [(p["base"]["target_entity"], p["head"]["target_entity"]) for p in flows["renamed"]] == [
        ("DB", "Postgres")
    ]
    assert [f["target_entity"] for f in flows["removed"]] == ["Legacy"]
    assert flows["added"] == []

    boundaries = diff["context"]["trust_boundaries"]
    assert boundaries["unchanged"] == 1
    assert _changes(boundaries) == []


def test_rows_without_generated_keys_match_by_name():
    diff = diff_rows(
        "assets",
        [_asset("Audit log", None)],
        [_asset("  audit   LOG ", None), _asset("Other", None)],
    )
    assert [a["name"] for a in diff["added"]] == ["Other"]
    assert diff["removed"] == []
    # Whitespace and case differ: matched, and shown as a rename of the label.
    assert len(diff["renamed"]) == 1


def test_identical_versions_have_no_changes():
    with patch("backend.db.crud_diff.embed_text", side_effect=_embed):
        diff = compare_snapshots(BASE, BASE)

    assert diff["summary"]["unchanged"] == 3
    for part in diff["context"].values():
        assert _changes(part) == []


def test_compare_threat_lists_falls_back_to_text_when_embedding_fails():
    with patch("backend.db.crud_diff.embed_text", side_effect=RuntimeError("no model")):
        diff = compare_threat_lists(BASE.threats, HEAD.threats)

    assert (diff.added, diff.removed) == (1, 1)
    assert (diff.base_count, diff.head_count) == (3, 3)
