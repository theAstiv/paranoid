"""Markdown export for human-readable threat model documents.

Produces clean Markdown suitable for PRs, Confluence, Notion, and security review docs.
"""

import html
import re
from datetime import UTC, datetime
from typing import Any

from backend.export._common import (
    MERMAID_DIAGRAM_PREFIXES,
    attack_techniques_display,
    cvss_display,
    dependency_findings_rows,
    dependency_location,
)
from backend.export.context_diagram import context_to_mermaid


# The media type comes from the diagram's kind, never from stored text.
_IMAGE_MEDIA_TYPES = {"png": "image/png", "jpeg": "image/jpeg"}
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def export_markdown(
    threats: list[dict[str, Any]],
    model_id: str,
    framework: str,
    title: str | None = None,
    source_file: str | None = None,
    include_header: bool = True,
    description: str | None = None,
    assumptions: list[str] | None = None,
    assets: list[dict[str, Any]] | None = None,
    flows: list[dict[str, Any]] | None = None,
    trust_boundaries: list[dict[str, Any]] | None = None,
    attack_trees: dict[str, dict[str, Any]] | None = None,
    test_suites: dict[str, dict[str, Any]] | None = None,
    gap_summaries: list[str] | None = None,
    dependency_scans: list[dict[str, Any]] | None = None,
    diagrams: list[dict[str, Any]] | None = None,
    code_routes: list[dict[str, Any]] | None = None,
    route_count: int | None = None,
    edited_context_diagram: str | None = None,
) -> str:
    """Export threats to Markdown format.

    Args:
        threats: List of threat dicts. Accepts both DB row shape (flat DREAD fields:
                 dread_score, dread_damage, ...) and model_dump() shape (nested dread dict).
        model_id: Unique identifier for this threat model run.
        framework: Framework used (STRIDE or MAESTRO).
        title: Optional display title. Falls back to model_id[:8].
        source_file: Optional path to the analyzed input file.
        include_header: If False, skips the H1 heading and metadata block.
                        Useful when embedding into an existing document.
        description: Optional system description text (prose or Mermaid source).
        assumptions: Optional list of assumption strings.
        assets: Optional list of asset dicts from the DB.
        flows: Optional list of data flow dicts from the DB.
        trust_boundaries: Optional list of trust boundary dicts from the DB.
        attack_trees: Optional mapping of threat_id -> AttackTree.model_dump().
        test_suites: Optional mapping of threat_id -> TestSuite.model_dump().
        dependency_scans: Optional list of dependency_scans DB rows (see
                          backend.db.crud.list_dependency_scans).
        diagrams: Optional list of model_diagrams rows (name, kind, content) —
                  the uploaded architecture diagrams. A context diagram is
                  generated from assets/flows/trust_boundaries either way.
        code_routes: Optional HTTP routes from the code source (stored with the
                     code summary); the context diagram shows them as entry points.
        route_count: Total routes when code_routes is a truncated list.
        edited_context_diagram: The user's saved edit of the context diagram.
                  Shown instead of the generated one (once, not twice); the
                  caller leaves it out of ``diagrams``.

    Returns:
        Markdown string ready to write to a .md file.
    """
    lines: list[str] = []

    display_title = _esc(title or model_id[:8])
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    if include_header:
        lines.append(f"# Threat Model: {display_title}")
        lines.append("")
        lines.append(
            f"**Framework:** {framework} | **Model ID:** `{model_id[:8]}` | **Generated:** {generated_at}"
        )
        if source_file:
            lines.append(f"**Source:** `{source_file}`")
        lines.append("")
        lines.append("---")
        lines.append("")

    # System Description
    if description:
        lines.append("## System Description")
        lines.append("")
        # Mermaid source gets a fenced code block; prose is plain text
        stripped = description.lstrip()
        if stripped.startswith(MERMAID_DIAGRAM_PREFIXES):
            lines.append("```mermaid")
            lines.append(stripped)
            lines.append("```")
        else:
            lines.append(_esc(description))
        lines.append("")
        lines.append("---")
        lines.append("")

    # Assumptions
    if assumptions:
        lines.append("## Assumptions")
        lines.append("")
        for a in assumptions:
            lines.append(f"- {_esc(a)}")
        lines.append("")
        lines.append("---")
        lines.append("")

    # Diagrams: the uploaded ones, then one generated from the context (BB-69)
    edited = (edited_context_diagram or "").strip()
    context_source = edited or context_to_mermaid(
        assets, flows, trust_boundaries, routes=code_routes, route_count=route_count
    )
    _append_diagram_section(lines, diagrams, context_source, edited=bool(edited))

    # Assets
    if assets:
        lines.append("## Assets")
        lines.append("")
        lines.append("| Name | Type | Description |")
        lines.append("|------|------|-------------|")
        for a in assets:
            name = _cell(a.get("name") or "—")
            atype = _cell(a.get("type") or "—")
            desc = _cell(a.get("description") or "—")
            lines.append(f"| {name} | {atype} | {desc} |")
        lines.append("")
        lines.append("---")
        lines.append("")

    # Data Flows
    if flows:
        lines.append("## Data Flows")
        lines.append("")
        lines.append("| Source | Target | Type | Description |")
        lines.append("|--------|--------|------|-------------|")
        for f in flows:
            src = _cell(f.get("source_entity") or "—")
            tgt = _cell(f.get("target_entity") or "—")
            ftype = _cell(f.get("flow_type") or "—")
            desc = _cell(f.get("flow_description") or "—")
            lines.append(f"| {src} | {tgt} | {ftype} | {desc} |")
        lines.append("")
        lines.append("---")
        lines.append("")

    # Trust Boundaries
    if trust_boundaries:
        lines.append("## Trust Boundaries")
        lines.append("")
        lines.append("| Source | Target | Purpose |")
        lines.append("|--------|--------|---------|")
        for tb in trust_boundaries:
            src = _cell(tb.get("source_entity") or "—")
            tgt = _cell(tb.get("target_entity") or "—")
            purpose = _cell(tb.get("purpose") or "—")
            lines.append(f"| {src} | {tgt} | {purpose} |")
        lines.append("")
        lines.append("---")
        lines.append("")

    # Dependency Findings
    if dependency_scans:
        lines.append("## Dependency Findings")
        lines.append("")
        lines.append("| Package | Capabilities | Flags |")
        lines.append("|---------|--------------|-------|")
        for pkg, categories, flags in dependency_findings_rows(dependency_scans):
            # `pkg` may come from an unvalidated package.json key (see
            # dependency_display_name) — a less trusted source than the LLM
            # or user-entered text everywhere else in this file (it can come
            # from a third-party repo cloned through auto-detect). Escaping
            # "|" alone only protects the table structure; wrapping in a code
            # span additionally stops the cell rendering as a live image,
            # `<img>`, or link (GFM applies `\|` escapes before parsing code
            # spans, so both together survive as literal text). A literal
            # backslash must be neutralised *first* — a package name ending
            # in "\" would otherwise turn a later "|" escape into "\\|",
            # which cmark-gfm still reads as an escaped pipe but which some
            # other renderers (older markdown-it, some Confluence/Notion
            # importers) read as an escaped backslash followed by a real
            # column separator, splitting the row.
            safe_pkg = pkg.replace("\\", "/").replace("`", "'").replace("|", "\\|")
            lines.append(f"| `{safe_pkg}` | {categories} | {flags} |")
        lines.append("")
        lines.append("---")
        lines.append("")

    # Summary table. The DREAD/CVSS columns are each shown only when at
    # least one threat actually has that score — a dread-only export
    # (today's default) must not grow an all-"—" CVSS column just because
    # the field exists on the model, and vice versa for a cvss-only export.
    show_dread = any(_extract_dread_score(t) is not None for t in threats)
    show_cvss = any(t.get("cvss_score") is not None for t in threats)

    lines.append("## Summary")
    lines.append("")
    header = ["#", "Threat", "Category", "Target", "Likelihood"]
    if show_dread:
        header.append("DREAD")
    if show_cvss:
        header.append("CVSS")
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "|".join("---" for _ in header) + "|")

    if not threats:
        lines.append("")
        lines.append("*No threats recorded.*")
        lines.append("")
        if gap_summaries:
            _append_gap_section(lines, gap_summaries)
        return "\n".join(lines)

    for i, t in enumerate(threats, 1):
        name = _cell(t.get("name") or "—")
        category = _cell(_category_from_row(t))
        target = _cell(t.get("target") or "—")
        likelihood = _cell(t.get("likelihood") or "—")
        row = [str(i), name, category, target, likelihood]
        if show_dread:
            row.append(_dread_score_cell(t))
        if show_cvss:
            row.append(_cvss_score_cell(t))
        lines.append("| " + " | ".join(row) + " |")

    lines.append("")
    lines.append("---")
    lines.append("")

    # Gap analysis (per iteration) — sits between Summary and Threats so reviewers
    # see how coverage evolved before reading the threat detail.
    if gap_summaries:
        _append_gap_section(lines, gap_summaries)

    # Threats by category
    lines.append("## Threats")
    lines.append("")

    grouped = _group_by_category(threats)
    global_idx = 1

    for category, category_threats in grouped.items():
        lines.append(f"### {_esc(category)}")
        lines.append("")

        for t in category_threats:
            name = _esc(t.get("name") or "unnamed")
            target = _esc(t.get("target") or "—")
            likelihood = _esc(t.get("likelihood") or "—")
            impact = _esc(t.get("impact") or "—")
            description = _esc((t.get("description") or "").strip())

            lines.append(f"#### {global_idx}. {name}")
            lines.append("")
            # A list, one item per line: consecutive plain lines rendered as a
            # single run-on paragraph (BB-67).
            lines.append(
                f"- **Target:** {target} | **Likelihood:** {likelihood} | **Impact:** {impact}"
            )

            dread_line = _dread_display(t)
            if dread_line:
                lines.append(f"- {dread_line}")

            cvss_value = cvss_display(t)
            if cvss_value:
                lines.append(f"- **CVSS:** {cvss_value}")

            techniques_line = attack_techniques_display(t)
            if techniques_line:
                lines.append(f"- **ATT&CK/ATLAS:** {techniques_line}")

            location = dependency_location(t)
            if location:
                # Untrusted (a third-party package's file path): a code span,
                # with backticks and pipes neutralised as for package names above.
                safe = location.replace("\\", "/").replace("`", "'").replace("|", "\\|")
                lines.append(f"- **Dependency:** `{safe}`")

            lines.append("")

            if description:
                lines.append(f"> {description}")
                lines.append("")

            mitigations = t.get("mitigations") or []
            if mitigations:
                lines.append("**Mitigations:**")
                for m in mitigations:
                    label, clean = _mitigation_label(m)
                    clean = _esc(clean)
                    if label != "Mitigation":
                        lines.append(f"- [{label[0]}] {clean}")
                    else:
                        lines.append(f"- {clean}")
                lines.append("")

            # Attack tree (Mermaid graph)
            tid = str(t.get("id") or "")
            if attack_trees and tid in attack_trees:
                tree = attack_trees[tid]
                mermaid_src = (tree.get("mermaid_source") or "").strip()
                if mermaid_src:
                    lines.append("**Attack Tree:**")
                    lines.append("")
                    lines.append("```mermaid")
                    lines.append(mermaid_src)
                    lines.append("```")
                    lines.append("")

            # Test cases (Gherkin)
            if test_suites and tid in test_suites:
                suite = test_suites[tid]
                gherkin_src = (suite.get("gherkin_source") or "").strip()
                if gherkin_src:
                    lines.append("**Test Cases:**")
                    lines.append("")
                    lines.append("```gherkin")
                    lines.append(gherkin_src)
                    lines.append("```")
                    lines.append("")

            global_idx += 1

    return "\n".join(lines)


def _append_diagram_section(
    lines: list[str],
    diagrams: list[dict[str, Any]] | None,
    context_source: str,
    edited: bool = False,
) -> None:
    """Append the uploaded diagrams and the context diagram (generated or edited), if any."""
    if not diagrams and not context_source:
        return
    lines.append("## Diagrams")
    lines.append("")
    for diagram in diagrams or []:
        name = _esc(" ".join(str(diagram.get("name") or "Diagram").split()))
        kind = diagram.get("kind")
        content = diagram.get("content") or ""
        lines.append(f"### {name}")
        lines.append("")
        if kind == "mermaid":
            source = content.strip()
            if source:
                fence = _fence_for(source)
                lines.append(f"{fence}mermaid")
                lines.append(source)
                lines.append(fence)
            else:
                lines.append("*(Empty diagram.)*")
        elif kind in _IMAGE_MEDIA_TYPES:
            data = "".join(content.split())
            # Validated so a stored value can't close the link and add markup.
            if data and _BASE64_RE.fullmatch(data):
                alt = name.replace("[", "(").replace("]", ")")
                lines.append(f"![{alt}](data:{_IMAGE_MEDIA_TYPES[kind]};base64,{data})")
            else:
                lines.append("*(This image could not be included.)*")
        else:
            lines.append("*(Unsupported diagram type.)*")
        lines.append("")
    if context_source:
        if edited:
            lines.append("### Context diagram (edited)")
            lines.append("")
            lines.append(
                "*Generated from the context, then edited in Review Context and saved as "
                "an input diagram. It may differ from the tables below.*"
            )
        else:
            lines.append("### Context diagram (generated)")
            lines.append("")
            lines.append(
                "*Drawn from the assets, data flows and trust boundaries below. "
                "Dotted links are trust boundaries.*"
            )
        lines.append("")
        source = context_source.strip()
        fence = _fence_for(source)
        lines.append(f"{fence}mermaid")
        lines.append(source)
        lines.append(fence)
        lines.append("")
    lines.append("---")
    lines.append("")


def _fence_for(source: str) -> str:
    """A backtick fence longer than any backtick run in ``source``, so it can't close early."""
    longest = max((len(run) for run in re.findall(r"`+", source)), default=0)
    return "`" * max(3, longest + 1)


def _append_gap_section(lines: list[str], gap_summaries: list[str]) -> None:
    """Append the per-iteration gap analysis section to the markdown buffer."""
    lines.append("## Gap Analysis (Per Iteration)")
    lines.append("")
    for i, gap in enumerate(gap_summaries, 1):
        lines.append(f"### Iteration {i}")
        lines.append("")
        lines.append(_esc(gap.strip()) or "*(empty)*")
        lines.append("")
    lines.append("---")
    lines.append("")


def _esc(text: str) -> str:
    """Escape HTML in user or LLM text (BB-09).

    Markdown passes raw HTML through, so a title like ``<img src=x onerror=...>``
    would run in any viewer that renders it. Fenced blocks (Mermaid, Gherkin) and
    code spans are already inert and are left alone, or their source would show
    entities.
    """
    return html.escape(text, quote=False)


def _cell(text: str) -> str:
    """`_esc` plus the table-cell escape for "|"."""
    return _esc(text).replace("|", "\\|")


def _category_from_row(row: dict[str, Any]) -> str:
    """Return the threat category from a DB row or model_dump dict."""
    return row.get("stride_category") or row.get("maestro_category") or "Unknown"


def _group_by_category(
    threats: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Group threats by category, preserving first-seen order."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for t in threats:
        cat = _category_from_row(t)
        if cat not in grouped:
            grouped[cat] = []
        grouped[cat].append(t)
    return grouped


def _dread_score_cell(row: dict[str, Any]) -> str:
    """Return DREAD score string for the summary table cell, or '—' if absent."""
    score = _extract_dread_score(row)
    if score is None:
        return "—"
    return f"**{score:.1f}**"


def _cvss_score_cell(row: dict[str, Any]) -> str:
    """Return CVSS score string for the summary table cell, or '—' if absent."""
    score = row.get("cvss_score")
    if score is None:
        return "—"
    return f"**{score:.1f}**"


def _dread_display(row: dict[str, Any]) -> str | None:
    """Return full DREAD line for threat detail section, or None if absent.

    Handles two input shapes:
    - Flat DB rows: row["dread_score"], row["dread_damage"], row["dread_reproducibility"], ...
    - Nested model_dump: row["dread"]["damage"], ... (no "score" key — it's a @property)
    """
    score = _extract_dread_score(row)
    if score is None:
        return None

    # Determine per-dimension values from whichever shape is present
    if row.get("dread_score") is not None:
        d = row.get("dread_damage")
        r = row.get("dread_reproducibility")
        e = row.get("dread_exploitability")
        a = row.get("dread_affected_users")
        di = row.get("dread_discoverability")
    else:
        dread_dict = row.get("dread") or {}
        d = dread_dict.get("damage")
        r = dread_dict.get("reproducibility")
        e = dread_dict.get("exploitability")
        a = dread_dict.get("affected_users")
        di = dread_dict.get("discoverability")

    if all(v is not None for v in [d, r, e, a, di]):
        return f"**DREAD:** {score:.1f}/10 *(D:{d} R:{r} E:{e} A:{a} Di:{di})*"
    return f"**DREAD:** {score:.1f}/10"


def _extract_dread_score(row: dict[str, Any]) -> float | None:
    """Extract DREAD composite score from either flat or nested dict shape.

    Flat DB row: uses the pre-computed dread_score column.
    Nested model_dump: computes average from the 5 dimension fields.
    The nested shape has no "score" key because DreadScore.score is a @property.
    """
    # Flat DB row shape
    if row.get("dread_score") is not None:
        return float(row["dread_score"])

    # Nested model_dump shape (no "score" key)
    dread = row.get("dread")
    if isinstance(dread, dict) and dread:
        try:
            return sum(dread.values()) / 5.0
        except (TypeError, ZeroDivisionError):
            return None

    return None


def _mitigation_label(m: str) -> tuple[str, str]:
    """Parse [P]/[D]/[C] mitigation tag. Returns (label, clean_text)."""
    if m.startswith("[P]"):
        return "Preventive", m[3:].strip()
    if m.startswith("[D]"):
        return "Detective", m[3:].strip()
    if m.startswith("[C]"):
        return "Containment", m[3:].strip()
    return "Mitigation", m.strip()
