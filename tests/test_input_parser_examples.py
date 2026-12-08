"""The XML-tagged example inputs must reach the prompt whole.

`parse_*_component_description` / `parse_*_assumptions` used to rebuild the
text from a few known fields, so every `- **Key:** value` line and every
section the parser didn't know about was dropped (the UPI example lost 72%
of its component description). These tests take every field value written in
each example's tagged blocks and check that it survives into the text the CLI
hands to the pipeline.
"""

import time
from pathlib import Path

import pytest

from backend.pipeline.input_parser import (
    _extract_bulleted_list,
    _extract_key_value,
    _extract_subsections,
    _extract_xml_section,
    format_structured_assumptions_for_prompt,
    format_structured_description_for_prompt,
    parse_maestro_assumptions,
    parse_maestro_component_description,
    parse_stride_assumptions,
    parse_stride_component_description,
)
from cli.input.file_loader import parse_structured_input


EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
EXAMPLE_FILES = sorted(EXAMPLES_DIR.glob("*-example-*.md"))


def _tagged_block(text: str, tag: str) -> str | None:
    start = text.find(f"<{tag}>")
    end = text.find(f"</{tag}>")
    if start == -1 or end == -1:
        return None
    return text[start + len(tag) + 2 : end]


def _field_values(block: str) -> list[str]:
    """Every value written in a tagged block, without bullets or bold keys."""
    values = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("```"):
            continue
        if line.startswith(("- ", "* ")):
            line = line[2:].strip()
        if line.startswith("**"):
            close = line.find("**", 2)
            line = line[close + 2 :].strip() if close != -1 else line
        if line:
            values.append(line)
    return values


def test_examples_are_found():
    assert len(EXAMPLE_FILES) >= 3


@pytest.mark.parametrize("path", EXAMPLE_FILES, ids=lambda p: p.stem)
def test_cli_structured_input_keeps_every_field_value(path):
    text = path.read_text(encoding="utf-8")
    description, assumptions = parse_structured_input(text)
    assert assumptions is not None
    output = description + "\n" + "\n".join(assumptions)

    is_maestro = "<maestro_component_description>" in text
    component_tag = "maestro_component_description" if is_maestro else "component_description"
    assumptions_tag = "maestro_assumptions" if is_maestro else "assumptions"

    for tag in (component_tag, assumptions_tag):
        block = _tagged_block(text, tag)
        assert block is not None, tag
        missing = [v for v in _field_values(block) if v not in output]
        assert missing == [], f"{path.name} <{tag}> lost {len(missing)} values: {missing[:5]}"


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("stride-example-upi-payments.md", ["Kotlin (Android)", "TLS 1.3 enforced", "mTLS"]),
        ("maestro-example-rag-chatbot.md", ["Pinecone", "Human-on-the-loop", "GPT-4 Turbo"]),
    ],
)
def test_formatters_keep_named_values(filename, expected):
    text = (EXAMPLES_DIR / filename).read_text(encoding="utf-8")
    if filename.startswith("maestro"):
        component = parse_maestro_component_description(text)
        assumptions = parse_maestro_assumptions(text)
    else:
        component = parse_stride_component_description(text)
        assumptions = parse_stride_assumptions(text)
    assert component is not None
    assert assumptions is not None
    output = format_structured_description_for_prompt(
        component
    ) + format_structured_assumptions_for_prompt(assumptions)
    for value in expected:
        assert value in output


def test_formatted_description_drops_markdown_fence_lines():
    text = (EXAMPLES_DIR / "stride-example-upi-payments.md").read_text(encoding="utf-8")
    component = parse_stride_component_description(text)
    assert component is not None
    formatted = format_structured_description_for_prompt(component)
    assert "```" not in formatted
    assert formatted.startswith("**Name:**")


def test_subsections_keep_inline_values():
    text = "**Technology Stack:**\n- **Language(s):** Kotlin (Android), Swift (iOS)\n"
    assert _extract_subsections(text, "Technology Stack:") == {
        "Language(s)": ["Kotlin (Android), Swift (iOS)"]
    }


# ---------------------------------------------------------------------------
# Untrusted text: the helpers must run in linear time (RULES.md)
# ---------------------------------------------------------------------------

_HOSTILE_INPUTS = [
    "<component_description>" * 5_000,
    "**Name:**" + " " * 50_000,
    "**Name:** " + "*" * 50_000,
    "**Technology Stack:**\n" + "- **" * 12_500,
    "**Dependencies:**\n" + "- \n" * 16_000,
    "<assumptions>" + "\n\n" * 25_000,
]


@pytest.mark.parametrize("hostile", _HOSTILE_INPUTS, ids=range(len(_HOSTILE_INPUTS)))
def test_helpers_are_fast_on_hostile_input(hostile):
    start = time.perf_counter()
    _extract_xml_section(hostile, "component_description")
    _extract_xml_section(hostile, "assumptions")
    _extract_key_value(hostile, "Name:")
    _extract_bulleted_list(hostile, "Dependencies:")
    _extract_subsections(hostile, "Technology Stack:")
    parse_stride_component_description(hostile)
    parse_maestro_assumptions(hostile)
    assert time.perf_counter() - start < 1.0
