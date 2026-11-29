"""System and code summarization nodes.

Contains summarize() for generating system summaries from descriptions/diagrams,
and summarize_code() for condensing code context into security-focused summaries.
"""

import json
import logging
import re
from pathlib import Path

from backend.models.extended import CodeContext, CodeRoute, CodeSummary, DiagramData
from backend.models.state import SummaryState
from backend.pipeline.nodes.helpers import (
    build_diagram_parts,
    build_xml_tag,
    format_assumptions,
    format_code_context,
    format_route,
)
from backend.pipeline.prompts import code_summary_prompt, stride_summary_prompt
from backend.providers.base import LLMProvider, ProviderError


logger = logging.getLogger(__name__)

# CodeSummary goes into every downstream prompt (~2 KB); a large API has hundreds of routes.
MAX_ROUTE_ENTRY_POINTS = 25


def entry_points_from_routes(
    routes: list[CodeRoute], limit: int = MAX_ROUTE_ENTRY_POINTS
) -> list[str]:
    """The routes context-link found, as CodeSummary.entry_points, in its order."""
    entries = [format_route(route) for route in routes[:limit]]
    if len(routes) > limit:
        entries.append(f"+{len(routes) - limit} more routes")
    return entries


async def summarize(
    description: str,
    architecture_diagram: str | None,
    assumptions: list[str] | None,
    code_context: CodeContext | None,
    provider: LLMProvider,
    diagrams: list[DiagramData] | None = None,
    temperature: float = 0.2,
    with_images: bool = True,
) -> SummaryState:
    """Generate system summary from description and optional diagram/code context.

    Args:
        description: User-provided system description
        architecture_diagram: DEPRECATED - use diagrams instead
        assumptions: Optional list of assumptions about the system
        code_context: Optional code context from context-link
        provider: LLM provider for generation
        diagrams: Optional diagrams (PNG/JPG/Mermaid), 1 or more
        temperature: Sampling temperature
        with_images: Whether to send PNG/JPEG diagram bytes via the vision
            API (False for the Ollama degrade path)

    Returns:
        SummaryState with generated summary
    """
    system_prompt = stride_summary_prompt()

    # Build prompt with XML tags
    prompt_parts = []

    # Handle diagrams: Mermaid goes in prompt, PNG/JPG goes via vision API
    diagram_text, images = build_diagram_parts(diagrams, with_images=with_images)
    if diagram_text:
        prompt_parts.append(diagram_text)
    elif architecture_diagram:  # Legacy support
        prompt_parts.append(build_xml_tag("architecture_diagram", architecture_diagram))

    prompt_parts.append(build_xml_tag("description", description))

    if assumptions:
        assumptions_text = format_assumptions(assumptions)
        prompt_parts.append(build_xml_tag("assumptions", assumptions_text))

    if code_context:
        code_text = format_code_context(code_context)
        prompt_parts.append(build_xml_tag("code_context", code_text))

    user_prompt = "".join(prompt_parts)
    full_prompt = f"{system_prompt}\n\n{user_prompt}"

    images = images or None

    # Generate structured output
    response = await provider.generate_structured(
        prompt=full_prompt,
        response_model=SummaryState,
        temperature=temperature,
        max_tokens=512,
        images=images,
    )

    return response


def _skeleton_scan_text(content: str) -> str:
    """Return text suitable for pattern scanning from raw source or a JSON skeleton.

    context-link tier-3 files are JSON objects with a "symbols" list whose
    entries carry a "signature" field.  Concatenating those signatures gives
    the same signal density as raw source for import/route detection.
    """
    stripped = content.strip()
    if stripped.startswith("{") and '"symbols"' in stripped:
        try:
            data = json.loads(content)
            sigs = [
                sym.get("signature", "") for sym in data.get("symbols", []) if sym.get("signature")
            ]
            if sigs:
                return "\n".join(sigs)
        except (ValueError, AttributeError):
            pass
    return content


def _deterministic_code_summary(code_context: CodeContext) -> CodeSummary:
    """Generate code summary from metadata when LLM unavailable.

    Fallback function that extracts CodeSummary from CodeContext metadata
    using pattern matching and heuristics. Used when summarize_code() fails.

    Args:
        code_context: Full code context with file contents

    Returns:
        CodeSummary extracted from file metadata and content patterns
    """
    tech_stack = []
    entry_points = []
    auth_patterns = []
    data_stores = []
    external_dependencies = []
    security_observations = []

    # Extract languages from file extensions and context-link language metadata
    extensions: set[str] = set()
    language_hints: set[str] = set()
    for file in code_context.files:
        ext = Path(file.path).suffix.lower()
        if ext:
            extensions.add(ext)
        if file.language:
            language_hints.add(file.language.lower().strip())

    ext_map = {
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".go": "Go",
        ".java": "Java",
        ".rb": "Ruby",
        ".php": "PHP",
        ".rs": "Rust",
        ".cpp": "C++",
        ".c": "C",
        ".cs": "C#",
    }
    for ext, lang in ext_map.items():
        if ext in extensions:
            tech_stack.append(lang)

    # Supplement with language names from context-link metadata (covers cases
    # where tier 3 skeleton files all share one extension but span multiple langs)
    lang_hint_map = {
        "javascript": "JavaScript",
        "typescript": "TypeScript",
        "python": "Python",
        "go": "Go",
        "java": "Java",
        "ruby": "Ruby",
        "php": "PHP",
        "rust": "Rust",
        "cpp": "C++",
        "c++": "C++",
        "c": "C",
        "csharp": "C#",
        "c#": "C#",
    }
    for hint, display in lang_hint_map.items():
        if hint in language_hints and display not in tech_stack:
            tech_stack.append(display)

    # Scan content for framework imports and security patterns.
    # Tier 3 files contain JSON skeletons from context-link; extract signature
    # text so route and import patterns can match against real code tokens.
    for file in code_context.files:
        raw = file.content
        scan_text = _skeleton_scan_text(raw)
        content = scan_text.lower()

        # Detect frameworks
        if "from fastapi" in content or "import fastapi" in content:
            if "FastAPI" not in tech_stack:
                tech_stack.append("FastAPI")
        if "from flask" in content or "import flask" in content:
            if "Flask" not in tech_stack:
                tech_stack.append("Flask")
        if (
            "import express" in content
            or "require('express')" in content
            or 'require("express")' in content
        ):
            if "Express.js" not in tech_stack:
                tech_stack.append("Express.js")
        if "import torch" in content or "from torch" in content:
            if "PyTorch" not in tech_stack:
                tech_stack.append("PyTorch")
        if "import tensorflow" in content or "from tensorflow" in content:
            if "TensorFlow" not in tech_stack:
                tech_stack.append("TensorFlow")

        # Detect HTTP routes — include both app.* and router.* (Express convention)
        route_patterns = [
            r"@app\.(get|post|put|delete|patch)\(['\"]([^'\"]+)",
            r"@router\.(get|post|put|delete|patch)\(['\"]([^'\"]+)",
            r"app\.(get|post|put|delete|patch)\(['\"]([^'\"]+)",
            r"router\.(get|post|put|delete|patch)\(['\"]([^'\"]+)",
        ]
        for pattern in route_patterns:
            for match in re.finditer(pattern, content):
                method = match.group(1).upper()
                path = match.group(2)
                entry_points.append(f"{method} {path}")

        # Detect auth patterns
        auth_keywords = ["jwt", "bcrypt", "oauth", "session", "token", "password"]
        for keyword in auth_keywords:
            if keyword in content:
                auth_patterns.append(f"Uses {keyword}")

        # Detect data stores
        db_keywords = {
            "sqlite": "SQLite",
            "postgres": "PostgreSQL",
            "mysql": "MySQL",
            "redis": "Redis",
            "mongodb": "MongoDB",
            "create table": "SQL database",
        }
        for keyword, name in db_keywords.items():
            if keyword in content and name not in data_stores:
                data_stores.append(name)

        # Detect external HTTP clients
        http_keywords = ["httpx", "requests", "fetch(", "axios"]
        for keyword in http_keywords:
            if keyword in content:
                external_dependencies.append(f"HTTP client: {keyword}")

        # Detect security anti-patterns
        if "eval(" in content:
            security_observations.append("CRITICAL: eval() usage detected (code injection risk)")
        if "pickle.load" in content:
            security_observations.append("WARNING: pickle.load() without integrity checks")
        if "shell=true" in content:
            security_observations.append(
                "WARNING: subprocess with shell=True (command injection risk)"
            )
        if re.search(r"select.*\+.*\+", content):
            security_observations.append("WARNING: SQL string concatenation detected")

    # Deduplicate
    tech_stack = list(set(tech_stack))
    entry_points = list(set(entry_points))[:10]  # Limit to 10
    auth_patterns = list(set(auth_patterns))
    data_stores = list(set(data_stores))
    external_dependencies = list(set(external_dependencies))

    # Generate raw summary
    lang_list = ", ".join(tech_stack) if tech_stack else "unknown languages"
    file_count = len(code_context.files)
    raw_summary = (
        f"Codebase with {file_count} files in {lang_list}. "
        f"Found {len(entry_points)} entry points, {len(data_stores)} data stores, "
        f"and {len(security_observations)} security observations."
    )

    return CodeSummary(
        tech_stack=tech_stack if tech_stack else ["Unknown"],
        entry_points=entry_points if entry_points else ["No entry points detected"],
        auth_patterns=auth_patterns if auth_patterns else ["No auth patterns detected"],
        data_stores=data_stores if data_stores else ["No data stores detected"],
        external_dependencies=external_dependencies
        if external_dependencies
        else ["No external dependencies detected"],
        security_observations=security_observations
        if security_observations
        else ["No security issues detected in automated scan"],
        raw_summary=raw_summary,
    )


async def summarize_code(
    code_context: CodeContext,
    provider: LLMProvider,
    temperature: float = 0.2,
) -> CodeSummary:
    """Generate security-focused code summary from code context.

    Produces a condensed CodeSummary (~2KB) from full CodeContext for
    downstream pipeline nodes. Falls back to deterministic extraction if
    LLM fails.

    Args:
        code_context: Full code context from context-link
        provider: LLM provider for generation
        temperature: Sampling temperature

    Returns:
        CodeSummary with structured security analysis
    """
    system_prompt = code_summary_prompt()
    code_text = format_code_context(code_context)
    user_prompt = build_xml_tag("code_context", code_text)
    full_prompt = f"{system_prompt}\n\n{user_prompt}"

    try:
        response = await provider.generate_structured(
            prompt=full_prompt,
            response_model=CodeSummary,
            temperature=temperature,
            max_tokens=1500,
        )
    except ProviderError as e:
        logger.warning(f"LLM code summarization failed: {e}. Using deterministic fallback.")
        response = _deterministic_code_summary(code_context)
    if code_context.routes:
        # context-link parsed the routes from the code; the LLM's list is a guess.
        response = response.model_copy(
            update={"entry_points": entry_points_from_routes(code_context.routes)}
        )
    return response
