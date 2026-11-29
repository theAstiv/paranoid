"""PDF export for human-readable threat model documents.

Produces a structured PDF suitable for sharing, archiving, and security review sign-off.
Uses reportlab platypus for layout — no external binaries required.
"""

import base64
import binascii
import logging
import re
from datetime import UTC, datetime
from io import BytesIO
from typing import Any

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    HRFlowable,
    Image,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.export._common import (
    MERMAID_DIAGRAM_PREFIXES,
    attack_techniques_display,
    cvss_display,
    dependency_findings_rows,
    dependency_location,
)
from backend.export.context_diagram import context_to_mermaid


logger = logging.getLogger(__name__)

# A diagram image never takes more than this much of a page's height.
_MAX_IMAGE_HEIGHT = 6.5 * inch


def export_pdf(
    threats: list[dict[str, Any]],
    model_id: str,
    framework: str,
    title: str | None = None,
    source_file: str | None = None,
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
) -> bytes:
    """Export threats to PDF format.

    Args:
        threats: List of threat dicts. Accepts both DB row shape (flat DREAD fields:
                 dread_score, dread_damage, ...) and model_dump() shape (nested dread dict).
        model_id: Unique identifier for this threat model run.
        framework: Framework used (STRIDE or MAESTRO).
        title: Optional display title. Falls back to model_id[:8].
        source_file: Optional path to the analyzed input file.
        description: Optional system description text (prose or Mermaid source).
        assumptions: Optional list of assumption strings.
        assets: Optional list of asset dicts from the DB.
        flows: Optional list of data flow dicts from the DB.
        trust_boundaries: Optional list of trust boundary dicts from the DB.
        attack_trees: Optional mapping of threat_id -> AttackTree.model_dump().
        test_suites: Optional mapping of threat_id -> TestSuite.model_dump().
        dependency_scans: Optional list of dependency_scans DB rows (see
                          backend.db.crud.list_dependency_scans).
        diagrams: Optional list of model_diagrams rows (name, kind, content).
                  Images are embedded; Mermaid is shown as source (no renderer
                  here, see Decision 11). A context diagram generated from
                  assets/flows/trust_boundaries follows them.
        code_routes / route_count: HTTP routes from the code source, drawn as
                  entry points in the context diagram (see export_markdown).
        edited_context_diagram: The user's saved edit, shown instead of the
                  generated context diagram; the caller leaves it out of ``diagrams``.

    Returns:
        PDF content as bytes, ready to write to a .pdf file.
    """
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.9 * inch,
        rightMargin=0.9 * inch,
        topMargin=0.9 * inch,
        bottomMargin=0.9 * inch,
    )

    styles = _build_styles()
    story: list[Any] = []

    display_title = title or model_id[:8]
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    # --- Header ---
    # Every user-supplied string goes through _escape_pdf_text: reportlab parses
    # Paragraph text as markup, and its <img src=...> tag fetches the URL or file
    # it names (server-side, synchronously), so an unescaped title was an SSRF and
    # could hang the server.
    story.append(Paragraph(f"Threat Model: {_escape_pdf_text(display_title)}", styles["h1"]))
    story.append(Spacer(1, 4))

    meta_parts = [
        f"<b>Framework:</b> {_escape_pdf_text(framework)}",
        f"<b>Model ID:</b> {model_id[:8]}",
        f"<b>Generated:</b> {generated_at}",
    ]
    if source_file:
        meta_parts.append(f"<b>Source:</b> {_escape_pdf_text(source_file)}")
    story.append(Paragraph("&nbsp;&nbsp;|&nbsp;&nbsp;".join(meta_parts), styles["meta"]))
    story.append(Spacer(1, 6))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#374151")))
    story.append(Spacer(1, 12))

    # --- System Description ---
    if description:
        story.append(Paragraph("System Description", styles["h2"]))
        story.append(Spacer(1, 6))
        # Render Mermaid source as a preformatted code block; prose as body text.
        # Decision 11 (tech-decision-rationale.md) explicitly rejects a Node/mermaid-cli dep.
        stripped_desc = description.lstrip()
        if stripped_desc.startswith(MERMAID_DIAGRAM_PREFIXES):
            for line in stripped_desc.splitlines():
                story.append(
                    Paragraph(
                        line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                        or "&nbsp;",
                        styles["code"],
                    )
                )
        else:
            story.append(Paragraph(_escape_pdf_text(description), styles["body"]))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Assumptions ---
    if assumptions:
        story.append(Paragraph("Assumptions", styles["h2"]))
        story.append(Spacer(1, 6))
        bullet_style = ParagraphStyle(
            "bullet",
            parent=styles["body"],
            leftIndent=12,
            spaceAfter=2,
        )
        for a in assumptions:
            story.append(Paragraph(f"• {_escape_pdf_text(a)}", bullet_style))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Diagrams: the uploaded ones, then one generated from the context (BB-69) ---
    edited = (edited_context_diagram or "").strip()
    context_source = edited or context_to_mermaid(
        assets, flows, trust_boundaries, routes=code_routes, route_count=route_count
    )
    if diagrams or context_source:
        story.append(Paragraph("Diagrams", styles["h2"]))
        story.append(Spacer(1, 6))
        for diagram in diagrams or []:
            story.extend(_diagram_flowables(diagram, styles, doc.width))
        if context_source:
            heading = "edited" if edited else "generated"
            story.append(Paragraph(f"Context diagram ({heading}, Mermaid)", styles["h3"]))
            note = (
                "Generated from the context, then edited in Review Context and saved as an "
                "input diagram. It may differ from the tables below."
                if edited
                else "Drawn from the assets, data flows and trust boundaries below. "
                "Dotted links are trust boundaries."
            )
            story.append(Paragraph(note, styles["body"]))
            story.append(Spacer(1, 3))
            story.extend(_code_lines(context_source, styles))
            story.append(Spacer(1, 8))
        story.append(Spacer(1, 6))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Assets ---
    if assets:
        story.append(Paragraph("Assets", styles["h2"]))
        story.append(Spacer(1, 6))
        story.append(_build_assets_table(assets))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Data Flows ---
    if flows:
        story.append(Paragraph("Data Flows", styles["h2"]))
        story.append(Spacer(1, 6))
        story.append(_build_flows_table(flows))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Trust Boundaries ---
    if trust_boundaries:
        story.append(Paragraph("Trust Boundaries", styles["h2"]))
        story.append(Spacer(1, 6))
        story.append(_build_trust_boundaries_table(trust_boundaries))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Dependency Findings ---
    if dependency_scans:
        story.append(Paragraph("Dependency Findings", styles["h2"]))
        story.append(Spacer(1, 6))
        story.append(_build_dependency_findings_table(dependency_scans))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 10))

    # --- Summary table ---
    story.append(Paragraph("Summary", styles["h2"]))
    story.append(Spacer(1, 6))
    story.append(_build_summary_table(threats, styles))
    story.append(Spacer(1, 18))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
    story.append(Spacer(1, 12))

    # --- Gap analysis (per iteration) ---
    if gap_summaries:
        story.append(Paragraph("Gap Analysis (Per Iteration)", styles["h2"]))
        story.append(Spacer(1, 6))
        for i, gap in enumerate(gap_summaries, 1):
            story.append(Paragraph(f"Iteration {i}", styles["h3"]))
            story.extend(_gap_analysis_flowables(gap.strip() or "(empty)", styles))
            story.append(Spacer(1, 6))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#9ca3af")))
        story.append(Spacer(1, 12))

    # --- Threat details by category ---
    story.append(Paragraph("Threats", styles["h2"]))
    story.append(Spacer(1, 8))

    if not threats:
        story.append(Paragraph("No threats recorded.", styles["body"]))
    else:
        grouped = _group_by_category(threats)
        global_idx = 1
        for category, category_threats in grouped.items():
            story.append(Paragraph(_escape_pdf_text(category), styles["h3"]))
            story.append(Spacer(1, 4))
            for t in category_threats:
                tid = str(t.get("id") or "")
                tree = attack_trees.get(tid) if attack_trees else None
                suite = test_suites.get(tid) if test_suites else None
                story.extend(
                    _threat_flowables(t, global_idx, styles, attack_tree=tree, test_suite=suite)
                )
                global_idx += 1
            story.append(Spacer(1, 6))

    footer_label = f"Threat Model — {display_title}"

    def _draw_footer(canvas: Canvas, _doc: SimpleDocTemplate) -> None:
        """Render page number + title strip at the bottom of every page."""
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#6b7280"))
        page_num = canvas.getPageNumber()
        canvas.drawString(0.9 * inch, 0.55 * inch, footer_label)
        canvas.drawRightString(letter[0] - 0.9 * inch, 0.55 * inch, f"Page {page_num}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_TABLE_STYLE_BASE = [
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ("FONTSIZE", (0, 0), (-1, 0), 8),
    ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
    ("TOPPADDING", (0, 0), (-1, 0), 6),
    ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
    ("FONTSIZE", (0, 1), (-1, -1), 8),
    ("TOPPADDING", (0, 1), (-1, -1), 4),
    ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
    ("VALIGN", (0, 0), (-1, 0), "MIDDLE"),  # header stays centred
    ("VALIGN", (0, 1), (-1, -1), "TOP"),  # data rows top-align so wrapped text reads cleanly
]


_CELL_STYLE = ParagraphStyle(
    "cell-base",
    fontName="Helvetica",
    fontSize=8,
    leading=10,
    textColor=colors.HexColor("#374151"),
)


def _cell(text: str | None) -> Paragraph:
    """Wrap a table cell value in a Paragraph so long strings soft-wrap."""
    return Paragraph(_escape_pdf_text(text or "—"), _CELL_STYLE)


def _build_assets_table(assets: list[dict[str, Any]]) -> Table:
    rows = [["Name", "Type", "Description"]]
    for a in assets:
        rows.append(
            [
                _cell(a.get("name")),
                _cell(a.get("type")),
                _cell(a.get("description")),
            ]
        )
    col_widths = [1.5 * inch, 1.2 * inch, 3.6 * inch]
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle(_TABLE_STYLE_BASE))
    return table


def _build_flows_table(flows: list[dict[str, Any]]) -> Table:
    rows = [["Source", "Target", "Type", "Description"]]
    for f in flows:
        rows.append(
            [
                _cell(f.get("source_entity")),
                _cell(f.get("target_entity")),
                _cell(f.get("flow_type")),
                _cell(f.get("flow_description")),
            ]
        )
    col_widths = [1.4 * inch, 1.4 * inch, 1.0 * inch, 2.5 * inch]
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle(_TABLE_STYLE_BASE))
    return table


def _build_trust_boundaries_table(trust_boundaries: list[dict[str, Any]]) -> Table:
    rows = [["Source", "Target", "Purpose"]]
    for tb in trust_boundaries:
        rows.append(
            [
                _cell(tb.get("source_entity")),
                _cell(tb.get("target_entity")),
                _cell(tb.get("purpose")),
            ]
        )
    col_widths = [1.6 * inch, 1.6 * inch, 3.1 * inch]
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle(_TABLE_STYLE_BASE))
    return table


def _build_dependency_findings_table(dependency_scans: list[dict[str, Any]]) -> Table:
    rows = [["Package", "Capabilities", "Flags"]]
    for pkg, categories, flags in dependency_findings_rows(dependency_scans):
        rows.append([_cell(pkg), _cell(categories), _cell(flags)])
    col_widths = [1.8 * inch, 3.1 * inch, 1.4 * inch]
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle(_TABLE_STYLE_BASE))
    return table


def _build_styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()

    h1 = ParagraphStyle(
        "h1",
        parent=base["Normal"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#111827"),
        spaceAfter=4,
        fontName="Helvetica-Bold",
    )
    h2 = ParagraphStyle(
        "h2",
        parent=base["Normal"],
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#1f2937"),
        spaceBefore=6,
        spaceAfter=4,
        fontName="Helvetica-Bold",
    )
    h3 = ParagraphStyle(
        "h3",
        parent=base["Normal"],
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#374151"),
        spaceBefore=8,
        spaceAfter=2,
        fontName="Helvetica-Bold",
    )
    h4 = ParagraphStyle(
        "h4",
        parent=base["Normal"],
        fontSize=10,
        leading=13,
        textColor=colors.HexColor("#111827"),
        spaceBefore=6,
        spaceAfter=2,
        fontName="Helvetica-Bold",
    )
    body = ParagraphStyle(
        "body",
        parent=base["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#374151"),
    )
    meta = ParagraphStyle(
        "meta",
        parent=base["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#6b7280"),
    )
    quote = ParagraphStyle(
        "quote",
        parent=base["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#4b5563"),
        leftIndent=12,
        borderPad=4,
    )
    mitigation = ParagraphStyle(
        "mitigation",
        parent=base["Normal"],
        fontSize=8,
        leading=12,
        textColor=colors.HexColor("#374151"),
        leftIndent=16,
        spaceAfter=1,
    )
    code = ParagraphStyle(
        "code",
        parent=base["Normal"],
        fontName="Courier",
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#1f2937"),
        leftIndent=16,
        spaceAfter=0,
        backColor=colors.HexColor("#f3f4f6"),
    )
    gap_body = ParagraphStyle(
        "gap_body",
        parent=base["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#374151"),
        leftIndent=8,
        spaceAfter=2,
    )

    return {
        "h1": h1,
        "h2": h2,
        "h3": h3,
        "h4": h4,
        "body": body,
        "meta": meta,
        "quote": quote,
        "mitigation": mitigation,
        "code": code,
        "gap_body": gap_body,
    }


def _build_summary_table(threats: list[dict[str, Any]], styles: dict[str, ParagraphStyle]) -> Table:
    # The DREAD/CVSS columns are each included only when at least one threat
    # actually has that score — a dread-only export (today's default) must
    # not grow an all-"—" CVSS column (and a narrower table overall) just
    # because the field exists on the model, and vice versa.
    show_dread = any(_extract_dread_score(t) is not None for t in threats)
    show_cvss = any(t.get("cvss_score") is not None for t in threats)

    header = ["#", "Threat", "Category", "Target", "Likelihood"]
    if show_dread:
        header.append("DREAD")
    if show_cvss:
        header.append("CVSS")
    rows = [header]

    # cell_style is a tighter body variant used inside Paragraph-wrapped table
    # cells so long names/targets soft-wrap instead of clipping.
    cell_style = ParagraphStyle(
        "cell",
        parent=styles["body"],
        fontSize=8,
        leading=10,
        spaceBefore=0,
        spaceAfter=0,
    )

    # Per-row severity background colour for the DREAD/CVSS cells. Critical/
    # high threats jump out at a glance; an absent score gets the row-default.
    dread_bg: list[tuple[int, Any]] = []
    cvss_bg: list[tuple[int, Any]] = []

    for i, t in enumerate(threats, 1):
        row = [
            str(i),
            Paragraph(_escape_pdf_text(t.get("name") or "—"), cell_style),
            Paragraph(_escape_pdf_text(_category_from_row(t)), cell_style),
            Paragraph(_escape_pdf_text(t.get("target") or "—"), cell_style),
            Paragraph(_escape_pdf_text(t.get("likelihood") or "—"), cell_style),
        ]
        if show_dread:
            dread = _extract_dread_score(t)
            row.append(f"{dread:.1f}" if dread is not None else "—")
            bg = _severity_background(dread)
            if bg is not None:
                dread_bg.append((i, bg))
        if show_cvss:
            cvss_score = t.get("cvss_score")
            row.append(f"{cvss_score:.1f}" if cvss_score is not None else "—")
            cvss_bg_color = _cvss_severity_background(cvss_score)
            if cvss_bg_color is not None:
                cvss_bg.append((i, cvss_bg_color))
        rows.append(row)

    col_widths = [0.3 * inch, 1.6 * inch, 1.0 * inch, 1.4 * inch, 1.0 * inch]
    if show_dread:
        col_widths.append(0.5 * inch)
    if show_cvss:
        col_widths.append(0.5 * inch)

    style_commands: list[Any] = [
        # Header row
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        # Data rows
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("TOPPADDING", (0, 1), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
        # Grid
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]

    # Bold the DREAD/CVSS score columns (whichever are present) so the
    # severity tier reads at a glance, and apply per-row severity
    # backgrounds AFTER the zebra-stripe so the colour wins for those cells.
    dread_col = 5 if show_dread else None
    cvss_col = (6 if show_dread else 5) if show_cvss else None
    for col in (dread_col, cvss_col):
        if col is not None:
            style_commands.append(("FONTNAME", (col, 1), (col, -1), "Helvetica-Bold"))
            style_commands.append(("ALIGN", (col, 1), (col, -1), "CENTER"))
    if dread_col is not None:
        for row_idx, bg in dread_bg:
            style_commands.append(("BACKGROUND", (dread_col, row_idx), (dread_col, row_idx), bg))
    if cvss_col is not None:
        for row_idx, bg in cvss_bg:
            style_commands.append(("BACKGROUND", (cvss_col, row_idx), (cvss_col, row_idx), bg))

    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle(style_commands))
    return table


def _severity_background(score: float | None):
    """DREAD severity background colour for the score cell.

    Bands match the DreadBadge component on the frontend so the printed PDF
    matches what reviewers see on screen.
    """
    if score is None:
        return None
    if score >= 8:
        return colors.HexColor("#fecaca")  # red-200 — Critical
    if score > 6:
        return colors.HexColor("#fed7aa")  # orange-200 — High
    if score >= 4:
        return colors.HexColor("#fef08a")  # yellow-200 — Medium
    return colors.HexColor("#e5e7eb")  # gray-200 — Low


def _cvss_severity_background(score: float | None):
    """CVSS v3.1 severity background colour for the score cell.

    Distinct thresholds from _severity_background's DREAD bands (4/6/8) —
    these match CVSS's own published severity cut points (4.0/7.0/9.0), the
    same ones CvssBadge uses on the frontend.
    """
    if score is None:
        return None
    if score >= 9.0:
        return colors.HexColor("#fecaca")  # red-200 — Critical
    if score >= 7.0:
        return colors.HexColor("#fed7aa")  # orange-200 — High
    if score >= 4.0:
        return colors.HexColor("#fef08a")  # yellow-200 — Medium
    return colors.HexColor("#e5e7eb")  # gray-200 — Low/None


def _threat_flowables(
    t: dict[str, Any],
    idx: int,
    styles: dict[str, ParagraphStyle],
    attack_tree: dict[str, Any] | None = None,
    test_suite: dict[str, Any] | None = None,
) -> list[Any]:
    parts: list[Any] = []

    name = t.get("name") or "unnamed"
    target = t.get("target") or "—"
    likelihood = t.get("likelihood") or "—"
    impact = t.get("impact") or "—"
    description = (t.get("description") or "").strip()

    parts.append(Paragraph(f"{idx}. {_escape_pdf_text(name)}", styles["h4"]))

    meta_line = (
        f"<b>Target:</b> {_escape_pdf_text(target)}&nbsp;&nbsp;|&nbsp;&nbsp;"
        f"<b>Likelihood:</b> {_escape_pdf_text(likelihood)}&nbsp;&nbsp;|&nbsp;&nbsp;"
        f"<b>Impact:</b> {_escape_pdf_text(impact)}"
    )
    dread_line = _dread_display(t)
    if dread_line:
        meta_line += f"&nbsp;&nbsp;|&nbsp;&nbsp;{dread_line}"
    cvss_value = cvss_display(t)
    if cvss_value:
        meta_line += f"&nbsp;&nbsp;|&nbsp;&nbsp;<b>CVSS:</b> {_escape_pdf_text(cvss_value)}"
    techniques_line = attack_techniques_display(t)
    if techniques_line:
        meta_line += (
            f"&nbsp;&nbsp;|&nbsp;&nbsp;<b>ATT&amp;CK/ATLAS:</b> {_escape_pdf_text(techniques_line)}"
        )
    location = dependency_location(t)
    if location:
        # Untrusted (a third-party package's file path); Paragraph text is markup.
        meta_line += f"&nbsp;&nbsp;|&nbsp;&nbsp;<b>Dependency:</b> {_escape_pdf_text(location)}"
    parts.append(Paragraph(meta_line, styles["body"]))

    if description:
        parts.append(Spacer(1, 3))
        parts.append(Paragraph(_escape_pdf_text(description), styles["quote"]))

    mitigations = t.get("mitigations") or []
    if mitigations:
        parts.append(Spacer(1, 3))
        parts.append(Paragraph("<b>Mitigations:</b>", styles["body"]))
        for m in mitigations:
            label, clean = _mitigation_label(m)
            clean_escaped = _escape_pdf_text(clean)
            if label != "Mitigation":
                parts.append(Paragraph(f"• [{label[0]}] {clean_escaped}", styles["mitigation"]))
            else:
                parts.append(Paragraph(f"• {clean_escaped}", styles["mitigation"]))

    # Attack tree (Mermaid source shown as preformatted text; PDF has no native Mermaid renderer)
    if attack_tree:
        mermaid_src = (attack_tree.get("mermaid_source") or "").strip()
        if mermaid_src:
            parts.append(Spacer(1, 4))
            parts.append(Paragraph("<b>Attack Tree (Mermaid):</b>", styles["body"]))
            for line in mermaid_src.splitlines():
                parts.append(
                    Paragraph(
                        line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                        or "&nbsp;",
                        styles["code"],
                    )
                )

    # Test cases (Gherkin source)
    if test_suite:
        gherkin_src = (test_suite.get("gherkin_source") or "").strip()
        if gherkin_src:
            parts.append(Spacer(1, 4))
            parts.append(Paragraph("<b>Test Cases (Gherkin):</b>", styles["body"]))
            for line in gherkin_src.splitlines():
                parts.append(
                    Paragraph(
                        line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                        or "&nbsp;",
                        styles["code"],
                    )
                )

    parts.append(Spacer(1, 6))
    return parts


def _code_lines(source: str, styles: dict[str, ParagraphStyle]) -> list[Any]:
    """One preformatted Paragraph per line, markup-escaped."""
    return [
        Paragraph(_escape_pdf_text(line) or "&nbsp;", styles["code"])
        for line in source.strip().splitlines()
    ]


def _diagram_flowables(
    diagram: dict[str, Any], styles: dict[str, ParagraphStyle], max_width: float
) -> list[Any]:
    """Heading plus the diagram: an image scaled to fit, or Mermaid source as text."""
    name = " ".join(str(diagram.get("name") or "Diagram").split())
    kind = diagram.get("kind")
    content = diagram.get("content") or ""
    parts: list[Any] = []
    if kind == "mermaid":
        parts.append(Paragraph(f"{_escape_pdf_text(name)} (Mermaid)", styles["h3"]))
        parts.extend(
            _code_lines(content, styles) or [Paragraph("(Empty diagram.)", styles["body"])]
        )
    elif kind in ("png", "jpeg"):
        parts.append(Paragraph(_escape_pdf_text(name), styles["h3"]))
        image = _image_flowable(content, max_width)
        parts.append(
            image
            if image is not None
            else Paragraph("(This image could not be included.)", styles["body"])
        )
    else:
        parts.append(Paragraph(_escape_pdf_text(name), styles["h3"]))
        parts.append(Paragraph("(Unsupported diagram type.)", styles["body"]))
    parts.append(Spacer(1, 8))
    return parts


def _image_flowable(content: str, max_width: float) -> Image | None:
    """Decode a stored base64 PNG/JPEG and scale it to the frame; None if unreadable.

    Uploads were validated with Pillow when stored, but a row can predate that
    or be damaged, and one bad image must not fail the whole report.
    """
    try:
        raw = base64.b64decode("".join(content.split()), validate=True)
        width, height = ImageReader(BytesIO(raw)).getSize()
    except (binascii.Error, ValueError, OSError, PILImage.DecompressionBombError) as exc:
        logger.warning("Skipping an unreadable diagram image in the PDF export: %s", exc)
        return None
    if width <= 0 or height <= 0:
        return None
    scale = min(max_width / width, _MAX_IMAGE_HEIGHT / height, 1.0)
    return Image(BytesIO(raw), width=width * scale, height=height * scale)


def _gap_analysis_flowables(text: str, styles: dict[str, ParagraphStyle]) -> list[Any]:
    """Parse gap analysis text into structured flowables.

    The LLM emits gap analysis as markdown with **bold** markers and
    inline gap sections separated by **Gap N**: patterns. This function
    splits the text into a summary paragraph followed by individual gap
    blocks with proper formatting.
    """
    parts: list[Any] = []

    gap_pattern = re.compile(r"\*\*Gap\s+(\d+)\*\*\s*:")
    sections = gap_pattern.split(text)

    summary = sections[0].strip()
    if summary:
        parts.append(Paragraph(_markdown_bold_to_html(summary), styles["gap_body"]))
        parts.append(Spacer(1, 4))

    # sections after split: [summary, gap_num_1, gap_text_1, gap_num_2, gap_text_2, ...]
    for i in range(1, len(sections) - 1, 2):
        gap_num = sections[i]
        gap_text = sections[i + 1].strip() if i + 1 < len(sections) else ""

        parts.append(
            Paragraph(
                f"<b>Gap {gap_num}:</b> {_markdown_bold_to_html(gap_text)}", styles["gap_body"]
            )
        )
        parts.append(Spacer(1, 3))

    return parts


def _markdown_bold_to_html(text: str) -> str:
    """Convert **bold** markdown to <b>bold</b> and escape XML entities."""
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escaped)


def _escape_pdf_text(text: str) -> str:
    """Escape XML entities so reportlab's Paragraph parser doesn't choke on `<`/`&`."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _category_from_row(row: dict[str, Any]) -> str:
    return row.get("stride_category") or row.get("maestro_category") or "Unknown"


def _group_by_category(
    threats: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for t in threats:
        cat = _category_from_row(t)
        if cat not in grouped:
            grouped[cat] = []
        grouped[cat].append(t)
    return grouped


def _extract_dread_score(row: dict[str, Any]) -> float | None:
    if row.get("dread_score") is not None:
        return float(row["dread_score"])
    dread = row.get("dread")
    if isinstance(dread, dict) and dread:
        try:
            return sum(dread.values()) / 5.0
        except (TypeError, ZeroDivisionError):
            return None
    return None


def _dread_display(row: dict[str, Any]) -> str | None:
    score = _extract_dread_score(row)
    if score is None:
        return None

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
        return f"<b>DREAD:</b> {score:.1f}/10 (D:{d} R:{r} E:{e} A:{a} Di:{di})"
    return f"<b>DREAD:</b> {score:.1f}/10"


def _mitigation_label(m: str) -> tuple[str, str]:
    if m.startswith("[P]"):
        return "Preventive", m[3:].strip()
    if m.startswith("[D]"):
        return "Detective", m[3:].strip()
    if m.startswith("[C]"):
        return "Containment", m[3:].strip()
    return "Mitigation", m.strip()
