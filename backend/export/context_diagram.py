"""Generate a Mermaid flowchart from a model's assets, flows and trust boundaries.

Used by the Markdown and PDF exports (BB-69) and, in Phase 2 B2, by Review
Context's diagram tab. Deterministic: the same context always gives the same
text, byte for byte, so two exports of a model diff cleanly.

A trust boundary in this codebase is a *pair* (source_entity, target_entity,
purpose): a crossing between two components, not a set of components inside
it. Mermaid places a node in at most one subgraph, so overlapping pairs can't
be drawn as subgraphs; each boundary is a dotted, labelled link between its
two ends instead, coloured apart from the data flows.

HTTP routes from a code source (B2, from context-link's ``extract``) are the
code's own view of the front door, and they don't map onto the asset rows: a
route names a handler symbol and a file, an asset names a component. So the
routes are not attached to the boundaries one by one. They go in one
``Code entry points`` subgraph (it holds only route nodes, so the one-subgraph
rule never bites), which an ``External callers`` node reaches across a dotted
boundary link styled like the others: every route is a place where untrusted
input crosses into the code. A solid "handled by" link then joins the subgraph
to the model's *entry component*, the internal component that its boundaries
(or failing those, its flows) most often join to an external ``Entity``. With
no such component that link is left out rather than guessed.
"""

from typing import Any

from backend.export._common import mermaid_label


# Amber, like the UI's warning colour; dashed so it never reads as a flow.
_BOUNDARY_LINK_STYLE = "stroke:#d97706,stroke-width:2px,stroke-dasharray:5 4"
_NODE_LABEL_MAX = 60
_EDGE_LABEL_MAX = 50

# Route nodes drawn; the rest become one "+N more routes" node.
MAX_ROUTE_NODES = 15
# Routes kept in the stored code summary; the diagram needs 15, the count keeps the rest.
MAX_STORED_ROUTES = 100
# The name an edited context diagram is saved under in model_diagrams (D9).
GENERATED_DIAGRAM_NAME = "generated"


def _key(name: str | None) -> str:
    """Case- and whitespace-insensitive identity for an entity name."""
    return " ".join(str(name or "").split()).casefold()


def _route_field(route: Any, name: str) -> str:
    value = route.get(name) if isinstance(route, dict) else getattr(route, name, None)
    return " ".join(str(value or "").split())


def _route_rows(routes: list[Any] | None) -> list[dict[str, Any]]:
    """Routes as ``{method, path, handler, file, line, framework}`` dicts, sorted and deduped.

    Accepts ``CodeRoute`` models or their dicts. Sorted by path, then method,
    then handler, so a diagram (and a stored list) never depends on the order
    context-link happened to return them in. A route without a path is dropped.
    """
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    for route in routes or []:
        path = _route_field(route, "path")
        if not path:
            continue
        method = _route_field(route, "method").upper() or "ALL"
        handler = _route_field(route, "handler")
        line = route.get("line") if isinstance(route, dict) else getattr(route, "line", 0)
        rows.setdefault(
            (path, method, handler),
            {
                "method": method,
                "path": path,
                "handler": handler or None,
                "file": _route_field(route, "file"),
                "line": line if isinstance(line, int) and line > 0 else 0,
                "framework": _route_field(route, "framework") or None,
            },
        )
    return [rows[key] for key in sorted(rows)]


def stored_routes(routes: list[Any] | None) -> dict[str, Any]:
    """The ``routes`` / ``route_count`` keys saved beside a model's code summary.

    ``threat_models`` has no column for routes and ``CodeSummary`` is also the
    LLM's response schema, so they ride in the stored summary JSON instead.
    """
    rows = _route_rows(routes)
    return {"routes": rows[:MAX_STORED_ROUTES], "route_count": len(rows)}


def routes_from_code_summary(code_summary: Any) -> tuple[list[dict[str, Any]], int]:
    """The routes saved in a model's ``code_summary`` (a dict or its JSON) and their total."""
    if not isinstance(code_summary, dict):
        return [], 0
    routes = code_summary.get("routes")
    if not isinstance(routes, list):
        return [], 0
    rows = _route_rows([r for r in routes if isinstance(r, dict)])
    count = code_summary.get("route_count")
    total = count if isinstance(count, int) and count > len(rows) else len(rows)
    return rows, total


def split_generated_diagram(
    diagrams: list[dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Separate the saved, edited context diagram from the other stored diagrams.

    Reports show the edited diagram once, as the context diagram, rather than
    as an input diagram next to a freshly generated one that says almost the
    same thing.
    """
    others: list[dict[str, Any]] = []
    edited: dict[str, Any] | None = None
    for row in diagrams or []:
        if edited is None and is_generated_diagram(row):
            edited = row
        else:
            others.append(row)
    return others, edited


def is_generated_diagram(row: dict[str, Any]) -> bool:
    """Whether a ``model_diagrams`` row is the saved edit of the context diagram."""
    return row.get("kind") == "mermaid" and row.get("name") == GENERATED_DIAGRAM_NAME


def _route_label(route: dict[str, Any]) -> str:
    text = f"{route['method']} {route['path']}"
    if route.get("handler"):
        text += f" → {route['handler']}"
    return mermaid_label(text, _NODE_LABEL_MAX)


def _entry_component(
    entity_keys: set[str],
    flow_edges: set[tuple[str, str, str]],
    crossings: set[tuple[str, str, str]],
) -> str | None:
    """The internal node the context most often joins to an external entity, or None.

    Boundaries count first: a boundary between an entity and a component is
    the crossing a route sits on. Flows from an entity break a tie, and stand
    in when no boundary has an entity on one side. Ties go to the first key.
    """
    scores: dict[str, list[int]] = {}
    for low, high, _ in crossings:
        if (low in entity_keys) != (high in entity_keys):
            inner = high if low in entity_keys else low
            scores.setdefault(inner, [0, 0])[0] += 1
    for source, target, _ in flow_edges:
        if source in entity_keys and target not in entity_keys:
            scores.setdefault(target, [0, 0])[1] += 1
    if not scores:
        return None
    return min(scores, key=lambda key: (-scores[key][0], -scores[key][1], key))


def context_to_mermaid(
    assets: list[dict[str, Any]] | None,
    flows: list[dict[str, Any]] | None,
    trust_boundaries: list[dict[str, Any]] | None,
    routes: list[Any] | None = None,
    route_count: int | None = None,
) -> str:
    """Return Mermaid ``flowchart LR`` source for the context, or "" if there is none.

    Nodes are the assets (``Entity`` rows as rounded stadiums) plus any flow or
    boundary endpoint that names no asset. An endpoint is matched to an asset
    by its ``*_asset_id`` link first (migration 0013), then by name ignoring
    case and spacing. Nodes, flows and boundaries are each sorted, and
    duplicates (same ends, same label) are drawn once.

    ``routes`` (``CodeRoute`` models or dicts) adds the entry-point subgraph
    described in the module docstring: the first ``MAX_ROUTE_NODES`` in sorted
    order, then "+N more routes". ``route_count`` is the total when ``routes``
    is a truncated list (the stored summary keeps at most ``MAX_STORED_ROUTES``).
    """
    assets = assets or []
    flows = flows or []
    trust_boundaries = trust_boundaries or []
    route_rows = _route_rows(routes)
    total_routes = max(route_count or 0, len(route_rows))

    labels: dict[str, str] = {}  # key -> display name (first spelling seen)
    entity_keys: set[str] = set()
    key_by_asset_id: dict[str, str] = {}

    for asset in sorted(assets, key=lambda a: (_key(a.get("name")), str(a.get("name") or ""))):
        key = _key(asset.get("name"))
        if not key:
            continue
        labels.setdefault(key, " ".join(str(asset["name"]).split()))
        if str(asset.get("type") or "").casefold() == "entity":
            entity_keys.add(key)
        if asset.get("id"):
            key_by_asset_id[str(asset["id"])] = key

    def endpoint(name: str | None, asset_id: str | None) -> str | None:
        if asset_id and str(asset_id) in key_by_asset_id:
            return key_by_asset_id[str(asset_id)]
        key = _key(name)
        if not key:
            return None
        labels.setdefault(key, " ".join(str(name).split()))
        return key

    edges: set[tuple[str, str, str]] = set()
    for flow in flows:
        source = endpoint(flow.get("source_entity"), flow.get("source_asset_id"))
        target = endpoint(flow.get("target_entity"), flow.get("target_asset_id"))
        if source and target:
            edges.add(
                (source, target, mermaid_label(flow.get("flow_description") or "", _EDGE_LABEL_MAX))
            )

    crossings: set[tuple[str, str, str]] = set()
    for boundary in trust_boundaries:
        ends = [
            endpoint(boundary.get("source_entity"), boundary.get("source_asset_id")),
            endpoint(boundary.get("target_entity"), boundary.get("target_asset_id")),
        ]
        if not all(ends):
            continue
        low, high = sorted(ends)  # a crossing has no direction
        purpose = " ".join(str(boundary.get("purpose") or "").split())
        crossings.add((low, high, mermaid_label(purpose or "Trust boundary", _EDGE_LABEL_MAX)))

    if not labels and not route_rows:
        return ""

    node_ids = {key: f"n{i}" for i, key in enumerate(sorted(labels), 1)}
    lines = ["flowchart LR"]
    for key in sorted(labels):
        label = mermaid_label(labels[key], _NODE_LABEL_MAX)
        shape = f'(["{label}"])' if key in entity_keys else f'["{label}"]'
        lines.append(f"    {node_ids[key]}{shape}")

    if route_rows:
        shown = route_rows[:MAX_ROUTE_NODES]
        title = f"Code entry points: {len(shown)} of {total_routes} routes"
        if len(shown) == total_routes:
            title = f"Code entry points: {total_routes} route{'s' if total_routes != 1 else ''}"
        # Fixed ids (r…, routes, callers) can't collide with the n… asset ids.
        lines.append(f'    subgraph routes["{title}"]')
        for i, route in enumerate(shown, 1):
            lines.append(f'        r{i}[/"{_route_label(route)}"/]')
        if total_routes > len(shown):
            lines.append(f'        r{len(shown) + 1}[/"+{total_routes - len(shown)} more routes"/]')
        lines.append("    end")
        lines.append('    callers(["External callers"])')

    for source, target, label in sorted(edges):
        arrow = f'-->|"{label}"|' if label else "-->"
        lines.append(f"    {node_ids[source]} {arrow} {node_ids[target]}")

    for low, high, label in sorted(crossings):
        lines.append(f'    {node_ids[low]} -.-|"{label}"| {node_ids[high]}')

    # linkStyle counts links in the order they were written: flows come first.
    boundary_links = list(range(len(edges), len(edges) + len(crossings)))
    if route_rows:
        boundary_links.append(len(edges) + len(crossings))
        lines.append('    callers -.-|"Untrusted input"| routes')
        entry = _entry_component(entity_keys, edges, crossings)
        if entry is not None:
            lines.append(f'    routes -->|"handled by"| {node_ids[entry]}')

    if boundary_links:
        indices = ",".join(str(i) for i in boundary_links)
        lines.append(f"    linkStyle {indices} {_BOUNDARY_LINK_STYLE}")

    return "\n".join(lines) + "\n"
