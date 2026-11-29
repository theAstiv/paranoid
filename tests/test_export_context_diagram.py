"""The context diagram generated for exports (Phase 2 B1, BB-69)."""

from itertools import permutations

from backend.export._common import mermaid_label
from backend.export.context_diagram import (
    MAX_ROUTE_NODES,
    MAX_STORED_ROUTES,
    context_to_mermaid,
    routes_from_code_summary,
    split_generated_diagram,
    stored_routes,
)
from backend.models.extended import CodeRoute


ASSETS = [
    {"id": "a-db", "name": "User DB", "type": "Asset", "description": "Postgres"},
    {"id": "a-api", "name": "API", "type": "Asset", "description": "REST"},
    {"id": "a-user", "name": "Customer", "type": "Entity", "description": "A browser"},
]
FLOWS = [
    {"source_entity": "Customer", "target_entity": "API", "flow_description": "Logs in over HTTPS"},
    {
        "source_entity": "api",  # different case, same asset
        "target_entity": "Users",  # renamed since; the link wins
        "target_asset_id": "a-db",
        "flow_description": "Reads profiles",
    },
    {"source_entity": "API", "target_entity": "Stripe", "flow_description": "Charges cards"},
]
BOUNDARIES = [
    {"source_entity": "Customer", "target_entity": "API", "purpose": "Internet edge"},
    {
        "source_entity": "API",
        "target_entity": "Customer",
        "purpose": "Internet edge",
    },  # same crossing
]

GOLDEN = """flowchart LR
    n1["API"]
    n2(["Customer"])
    n3["Stripe"]
    n4["User DB"]
    n1 -->|"Charges cards"| n3
    n1 -->|"Reads profiles"| n4
    n2 -->|"Logs in over HTTPS"| n1
    n1 -.-|"Internet edge"| n2
    linkStyle 3 stroke:#d97706,stroke-width:2px,stroke-dasharray:5 4
"""


def test_the_generated_diagram_matches_the_snapshot():
    assert context_to_mermaid(ASSETS, FLOWS, BOUNDARIES) == GOLDEN


def test_input_order_does_not_change_the_output():
    """Stable text, so two exports of one model diff cleanly."""
    for assets, flows, boundaries in zip(
        permutations(ASSETS), permutations(FLOWS), [BOUNDARIES, BOUNDARIES[::-1]] * 3, strict=True
    ):
        assert context_to_mermaid(list(assets), list(flows), boundaries) == GOLDEN


def test_an_empty_context_gives_no_diagram():
    assert context_to_mermaid(None, None, None) == ""
    assert context_to_mermaid([], [], []) == ""
    assert context_to_mermaid([{"name": "   ", "type": "Asset"}], [], []) == ""


def test_flow_endpoints_with_no_asset_become_nodes():
    out = context_to_mermaid([], [{"source_entity": "A", "target_entity": "B"}], [])
    assert out == 'flowchart LR\n    n1["A"]\n    n2["B"]\n    n1 --> n2\n'


def test_no_link_style_without_boundaries():
    assert "linkStyle" not in context_to_mermaid(ASSETS, FLOWS, [])


def test_a_hostile_name_cannot_break_out_of_its_label():
    """LLM- or user-written names reach the diagram; one must not add nodes or links."""
    hostile = 'DB"] --> evil["pwn'
    out = context_to_mermaid(
        [{"name": hostile, "type": "Asset"}],
        [{"source_entity": hostile, "target_entity": "X", "flow_description": 'a|"b"<img>'}],
        [],
    )
    lines = out.splitlines()
    assert lines[1] == '    n1["DB#34;] --#62; evil[#34;pwn"]'
    assert lines[3] == '    n1 -->|"a#124;#34;b#34;#60;img#62;"| n2'
    assert len(lines) == 4  # header, two nodes, one link: nothing injected
    for line in lines[1:]:
        # Only the label delimiters themselves are raw quotes.
        assert line.count('"') == 2


ROUTES = [
    {"method": "post", "path": "/login", "handler": "auth.login", "file": "app.py", "line": 12},
    {"method": "GET", "path": "/health"},
    {"method": "GET", "path": "/health"},  # the same route twice: drawn once
    {"method": "GET", "path": "/users/{id}", "handler": "users.get"},
]

GOLDEN_WITH_ROUTES = """flowchart LR
    n1["API"]
    n2(["Customer"])
    n3["Stripe"]
    n4["User DB"]
    subgraph routes["Code entry points: 3 routes"]
        r1[/"GET /health"/]
        r2[/"POST /login → auth.login"/]
        r3[/"GET /users/{id} → users.get"/]
    end
    callers(["External callers"])
    n1 -->|"Charges cards"| n3
    n1 -->|"Reads profiles"| n4
    n2 -->|"Logs in over HTTPS"| n1
    n1 -.-|"Internet edge"| n2
    callers -.-|"Untrusted input"| routes
    routes -->|"handled by"| n1
    linkStyle 3,4 stroke:#d97706,stroke-width:2px,stroke-dasharray:5 4
"""


def test_routes_become_an_entry_point_subgraph_matching_the_snapshot():
    assert context_to_mermaid(ASSETS, FLOWS, BOUNDARIES, routes=ROUTES) == GOLDEN_WITH_ROUTES


def test_route_order_does_not_change_the_output():
    for routes in permutations(ROUTES):
        assert context_to_mermaid(ASSETS, FLOWS, BOUNDARIES, routes=list(routes)) == (
            GOLDEN_WITH_ROUTES
        )


def test_routes_accept_coderoute_models():
    models = [CodeRoute(**r) for r in ROUTES]
    assert context_to_mermaid(ASSETS, FLOWS, BOUNDARIES, routes=models) == GOLDEN_WITH_ROUTES


def test_routes_cap_at_fifteen_with_a_more_node():
    routes = [{"method": "GET", "path": f"/r/{i:02d}"} for i in range(MAX_ROUTE_NODES + 5)]

    out = context_to_mermaid([], [], [], routes=routes)

    lines = out.splitlines()
    route_nodes = [line.strip() for line in lines if line.strip().startswith("r")]
    assert len(route_nodes) == MAX_ROUTE_NODES + 1
    assert route_nodes[0] == 'r1[/"GET /r/00"/]'
    assert route_nodes[MAX_ROUTE_NODES - 1] == f'r{MAX_ROUTE_NODES}[/"GET /r/14"/]'
    assert route_nodes[-1] == f'r{MAX_ROUTE_NODES + 1}[/"+5 more routes"/]'
    assert 'subgraph routes["Code entry points: 15 of 20 routes"]' in lines[1]
    # Routes alone still give a diagram, with no handler link (no entry component).
    assert "handled by" not in out
    assert lines[-1].endswith("stroke-dasharray:5 4")
    assert lines[-1].startswith("    linkStyle 0 ")


def test_a_stored_route_count_beyond_the_list_is_reported():
    out = context_to_mermaid([], [], [], routes=ROUTES, route_count=140)
    assert "Code entry points: 3 of 140 routes" in out
    assert 'r4[/"+137 more routes"/]' in out


def test_the_entry_component_prefers_boundaries_then_flows():
    assets = [
        {"name": "Web", "type": "Asset"},
        {"name": "Worker", "type": "Asset"},
        {"name": "User", "type": "Entity"},
    ]
    flows = [
        {"source_entity": "User", "target_entity": "Worker"},
        {"source_entity": "User", "target_entity": "Worker", "flow_description": "jobs"},
    ]
    route = [{"method": "GET", "path": "/"}]
    # n1 User, n2 Web, n3 Worker. Flows alone point at Worker...
    assert 'routes -->|"handled by"| n3' in context_to_mermaid(assets, flows, [], routes=route)
    # ...but one boundary between the user and Web outweighs them.
    boundary = [{"source_entity": "Web", "target_entity": "User", "purpose": "edge"}]
    out = context_to_mermaid(assets, flows, boundary, routes=route)
    assert 'routes -->|"handled by"| n2' in out
    # A boundary between two internal components says nothing about the entry.
    inner = [{"source_entity": "Web", "target_entity": "Worker", "purpose": "vpc"}]
    assert 'routes -->|"handled by"| n3' in context_to_mermaid(assets, flows, inner, routes=route)


def test_a_hostile_route_cannot_break_out_of_its_label():
    out = context_to_mermaid(
        [], [], [], routes=[{"method": "GET", "path": '/x"/] --> evil["pwn', "handler": "h|"}]
    )
    route_line = next(line for line in out.splitlines() if line.strip().startswith("r1"))
    assert route_line.strip() == 'r1[/"GET /x#34;/] --#62; evil[#34;pwn → h#124;"/]'
    assert route_line.count('"') == 2


def test_stored_routes_round_trip_sorted_capped_and_counted():
    routes = [{"method": "get", "path": f"/r/{i:03d}"} for i in range(MAX_STORED_ROUTES + 10)][::-1]

    saved = stored_routes(routes)

    assert saved["route_count"] == MAX_STORED_ROUTES + 10
    assert len(saved["routes"]) == MAX_STORED_ROUTES
    assert saved["routes"][0] == {
        "method": "GET",
        "path": "/r/000",
        "handler": None,
        "file": "",
        "line": 0,
        "framework": None,
    }
    rows, total = routes_from_code_summary({"tech_stack": [], **saved})
    assert rows == saved["routes"]
    assert total == MAX_STORED_ROUTES + 10


def test_routes_from_a_summary_without_routes_are_empty():
    assert routes_from_code_summary(None) == ([], 0)
    assert routes_from_code_summary({"tech_stack": []}) == ([], 0)
    assert routes_from_code_summary({"routes": "nope"}) == ([], 0)
    assert routes_from_code_summary({"routes": [{"method": "GET"}, 5]}) == ([], 0)


def test_split_generated_diagram_takes_only_the_mermaid_row_named_generated():
    rows = [
        {"name": "arch", "kind": "mermaid"},
        {"name": "generated", "kind": "png"},
        {"name": "generated", "kind": "mermaid", "content": "graph TD"},
    ]
    others, edited = split_generated_diagram(rows)
    assert edited is rows[2]
    assert others == rows[:2]
    assert split_generated_diagram(None) == ([], None)


def test_mermaid_label_escapes_collapses_and_truncates():
    assert mermaid_label('a "b"\n<c>|`d` #1') == "a #34;b#34; #60;c#62;#124;#96;d#96; #35;1"
    assert mermaid_label("x" * 100, max_length=10) == "xxxxxxxxx…"
    # "#" is escaped first, so an escape never gets escaped again.
    assert mermaid_label("#34;") == "#35;34;"
