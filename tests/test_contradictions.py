"""Tests for backend/pipeline/contradictions.py — the deterministic rule table.

Each rule has a case that fires and a neighbouring near-miss that must stay
quiet, so loosening or breaking a pattern fails a test either way.
"""

import time

import pytest

from backend.models.api import Contradiction, ContradictionSide
from backend.pipeline.contradictions import (
    _OPPOSING_RULES,
    _mermaid_labels,
    find_contradictions,
    merge_contradictions,
    verify_llm_contradictions,
)


_BASE = "A web portal sends orders to a fulfilment worker over a queue."


def _kinds(found: list[Contradiction]) -> list[str]:
    return [c.kind for c in found]


# ── Opposing claims: fire / neighbour ─────────────────────────────────────────

# (kind, description, assumptions, diagrams)
_FIRES = [
    (
        "hash_algorithm",
        _BASE + " User passwords are hashed with bcrypt.",
        ["Legacy accounts keep passwords as MD5 hashes."],
        [],
    ),
    (
        "transport_encryption",
        _BASE + " All service-to-service traffic uses TLS 1.3.",
        [],
        [
            "flowchart LR\n  portal[Web Portal] --> worker[Fulfilment Worker]\n  %% http://worker.internal:8080"
        ],
    ),
    (
        "authentication",
        _BASE + " The admin API requires no authentication.",
        ["The admin API is protected by JWT bearer tokens."],
        [],
    ),
    (
        "exposure",
        _BASE + " The portal is internet-facing.",
        ["The portal is internal only and reachable over the VPN."],
        [],
    ),
]

_QUIET = [
    (
        "hash_algorithm",
        _BASE + " User passwords are hashed with bcrypt.",
        ["File uploads are checked with SHA-256 checksums."],
        [],
    ),
    (
        "transport_encryption",
        _BASE + " All service-to-service traffic uses TLS 1.3.",
        [],
        [
            "flowchart LR\n  portal[Web Portal] --> worker[Fulfilment Worker]\n  %% https://worker.example.com"
        ],
    ),
    (
        "authentication",
        _BASE + " Authentication is required for the admin API.",
        ["The admin API is protected by JWT bearer tokens."],
        [],
    ),
    (
        "exposure",
        _BASE + " The portal is internet-facing.",
        ["The worker runs on an internal subnet."],
        [],
    ),
]


@pytest.mark.parametrize(("kind", "description", "assumptions", "diagrams"), _FIRES)
def test_opposing_rule_fires(kind, description, assumptions, diagrams):
    found = [c for c in find_contradictions(description, assumptions, diagrams) if c.kind == kind]
    assert len(found) == 1
    c = found[0]
    assert c.severity == "warning"
    assert c.left.source != c.right.source
    assert c.left.excerpt
    assert c.right.excerpt


@pytest.mark.parametrize(("kind", "description", "assumptions", "diagrams"), _QUIET)
def test_opposing_rule_stays_quiet_on_neighbour(kind, description, assumptions, diagrams):
    assert kind not in _kinds(find_contradictions(description, assumptions, diagrams))


def test_every_opposing_rule_has_a_firing_and_a_quiet_case():
    kinds = {r.kind for r in _OPPOSING_RULES}
    assert kinds == {k for k, *_ in _FIRES} == {k for k, *_ in _QUIET}


def test_opposing_claims_within_one_input_are_not_reported():
    desc = _BASE + " The gateway is internet-facing; the database is internal only."
    assert "exposure" not in _kinds(find_contradictions(desc, [], []))


def test_opposing_claim_reported_once_per_source_pair():
    desc = _BASE + " Passwords use bcrypt; legacy ones still use MD5."
    found = find_contradictions(desc, ["We migrated from MD5 to argon2."], [])
    assert _kinds(found).count("hash_algorithm") == 1


def test_contradiction_excerpt_quotes_the_assumption_it_came_from():
    found = find_contradictions(
        _BASE + " User passwords are hashed with bcrypt.",
        ["Rate limiting at the edge.", "Legacy accounts keep passwords as MD5 hashes."],
        [],
    )
    c = next(c for c in found if c.kind == "hash_algorithm")
    assert c.right.source == "assumptions"
    assert "MD5" in c.right.excerpt
    assert "Rate limiting" not in c.right.excerpt


# ── Data stores ───────────────────────────────────────────────────────────────


def test_data_store_in_assumptions_but_not_description_fires():
    found = find_contradictions(_BASE, ["Redis is encrypted at rest."], [])
    stores = [c for c in found if c.kind == "data_store"]
    assert len(stores) == 1
    assert stores[0].left.source == "assumptions"
    assert stores[0].right == ContradictionSide(source="description", excerpt="")
    assert "Redis" in stores[0].message


def test_data_store_named_in_both_stays_quiet():
    found = find_contradictions(_BASE + " Sessions live in Redis.", ["Redis is encrypted."], [])
    assert "data_store" not in _kinds(found)


def test_data_store_in_description_missing_from_diagrams_fires():
    diagram = "flowchart LR\n  portal[Web Portal] --> worker[Fulfilment Worker]"
    found = find_contradictions(_BASE + " Orders are stored in PostgreSQL.", [], [diagram])
    stores = [c for c in found if c.kind == "data_store"]
    assert len(stores) == 1
    assert stores[0].right == ContradictionSide(source="diagram", excerpt="")


def test_data_store_in_description_without_any_diagram_stays_quiet():
    found = find_contradictions(_BASE + " Orders are stored in PostgreSQL.", [], [])
    assert "data_store" not in _kinds(found)


# ── Mermaid node labels ───────────────────────────────────────────────────────


def test_diagram_node_absent_from_description_fires():
    diagram = "flowchart LR\n  portal[Web Portal] -->|calls (https)| pay[Payment Gateway]"
    found = [c for c in find_contradictions(_BASE, [], [diagram]) if c.kind == "diagram_node"]
    assert [c.left.excerpt for c in found] == ["Payment Gateway"]
    assert found[0].severity == "info"


def test_diagram_node_mentioned_in_plural_stays_quiet():
    diagram = "flowchart LR\n  portal[Web Portal] --> pay[Payment Gateway]"
    desc = _BASE + " It talks to two payment gateways."
    assert "diagram_node" not in _kinds(find_contradictions(desc, [], [diagram]))


def test_diagram_node_that_is_a_data_store_is_left_to_the_store_rule():
    diagram = "flowchart LR\n  portal[Web Portal] --> cache[(Redis)]"
    found = find_contradictions(_BASE, [], [diagram])
    assert "diagram_node" not in _kinds(found)
    assert "data_store" in _kinds(found)


def test_mermaid_labels_parses_shapes_and_skips_edge_labels():
    src = (
        "graph TD\n"
        "  %% a comment [Ignored]\n"
        "  a[Web App] -->|uses (tls)| b((Auth Service))\n"
        '  c{"Router"} --> d[/Batch Job/]\n'
        "  subgraph vpc [Private VPC]\n"
        "  end\n"
        "  style a fill:#fff\n"
    )
    assert _mermaid_labels(src) == ["Web App", "Auth Service", "Router", "Batch Job"]


def test_mermaid_labels_reads_sequence_participants():
    src = "sequenceDiagram\n  participant U as Browser\n  actor Admin\n  U->>Admin: hello"
    assert _mermaid_labels(src) == ["Browser", "Admin"]


def test_mermaid_labels_recovers_after_an_unclosed_shape():
    src = "graph TD\n  a[oops --> b[Real Node]\n  c(also open --> d {{Router}}"
    assert _mermaid_labels(src) == ["Real Node", "Router"]


@pytest.mark.parametrize(
    "src",
    [
        "graph TD\n" + "A" * 50_000,
        "graph TD\nA" + "\t" * 50_000,
        "graph TD\n[" + ">" * 50_000,
        "graph TD\na[" + "b> " * 20_000,
        "graph TD\nA[" + " " * 50_000,
        "graph TD\na[" + "<" * 50_000 + "]",
        "sequenceDiagram\nactor ! as " + " " * 50_000 + "x",
        "sequenceDiagram\nactor !" + " " * 50_000 + "x",
    ],
    ids=[
        "long-id",
        "id-then-tabs",
        "bracket-then-gt",
        "unclosed-label-of-gt-shapes",
        "open-shape-spaces",
        "many-lt",
        "participant-as-spaces",
        "participant-spaces",
    ],
)
def test_mermaid_labels_runs_in_linear_time_on_hostile_input(src):
    # CodeQL py/polynomial-redos: these inputs took seconds to minutes with the
    # old patterns; linear patterns finish in milliseconds.
    started = time.perf_counter()
    _mermaid_labels(src)
    assert time.perf_counter() - started < 1.0


def test_mermaid_labels_ignores_other_diagram_types():
    assert _mermaid_labels("erDiagram\n  CUSTOMER ||--o{ ORDER : places") == []


def test_diagram_node_findings_are_capped():
    nodes = "\n".join(f"  n{i}[Widget{i}x Thing{i}y]" for i in range(10))
    found = find_contradictions(_BASE, [], [f"flowchart LR\n{nodes}"])
    assert _kinds(found).count("diagram_node") == 5


# ── LLM verification and merge ────────────────────────────────────────────────


def _llm(kind, left, right, message="m") -> Contradiction:
    return Contradiction(
        kind=kind,
        severity="warning",
        left=ContradictionSide(source=left[0], excerpt=left[1]),
        right=ContradictionSide(source=right[0], excerpt=right[1]),
        message=message,
    )


def test_verify_drops_invented_quotes_and_keeps_real_ones():
    desc = _BASE + " Admins sign in with SSO."
    real = _llm("other", ("description", "admins sign in with SSO"), ("assumptions", "local"))
    invented = _llm("other", ("description", "passwords are emailed"), ("assumptions", "local"))
    both_empty = _llm("other", ("description", ""), ("assumptions", ""))
    kept = verify_llm_contradictions(
        [real, invented, both_empty], desc, ["Admins use local accounts."], []
    )
    assert kept == [real]


def test_merge_keeps_deterministic_and_drops_llm_duplicates():
    det = find_contradictions(
        _BASE + " User passwords are hashed with bcrypt.",
        ["Legacy accounts keep passwords as MD5 hashes."],
        [],
    )
    dup = _llm("hash_algorithm", ("assumptions", "MD5"), ("description", "bcrypt"))
    new = _llm("other", ("description", "orders"), ("assumptions", "no orders"))
    merged = merge_contradictions(det, [dup, new])
    assert merged == [*det, new]
