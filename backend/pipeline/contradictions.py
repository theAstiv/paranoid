"""Deterministic contradiction check for the wizard's pre-flight (D8).

Compares the three pre-flight inputs — the description, the assumptions and
the Mermaid diagram sources — and reports claims that cannot both be true.
Code is out of scope here: it needs the code source at pre-flight time.

Two families of rules:
  * opposing claims (``_OPPOSING_RULES``): one side's pattern in one input and
    the other side's pattern in a *different* input (bcrypt vs md5, TLS vs
    http://, "no authentication" vs an auth mechanism, public vs internal only).
    A single input saying both is left alone on purpose: "the gateway is public,
    the database internal only" is a normal sentence, not a contradiction.
  * absences: a data store named in one input but not another, and a Mermaid
    node label the description never mentions.

Also verifies and merges the LLM's contradictions (``merge_contradictions``).
Pure functions only: no IO, no LLM.
"""

import re
from dataclasses import dataclass

from backend.models.api import Contradiction, ContradictionSide, ContradictionSource


_EXCERPT_CONTEXT = 50
_MAX_DIAGRAM_NODE_FINDINGS = 5
_MAX_LLM_FINDINGS = 10


@dataclass(frozen=True)
class _OpposingRule:
    kind: str
    left: re.Pattern[str]
    right: re.Pattern[str]
    severity: str
    hint: str


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_OPPOSING_RULES: tuple[_OpposingRule, ...] = (
    _OpposingRule(
        kind="hash_algorithm",
        left=_rx(r"\b(bcrypt|argon2(?:id|i|d)?|scrypt|pbkdf2)\b"),
        right=_rx(r"\b(md5|sha-?1)\b"),
        severity="warning",
        hint="state which algorithm protects passwords and secrets",
    ),
    _OpposingRule(
        kind="transport_encryption",
        left=_rx(r"\b(m?tls|https|ssl)\b"),
        right=_rx(
            r"(http://[^\s)\]>\"']*"
            r"|\bplain[\s-]?http\b"
            r"|\b(?:unencrypted|cleartext|plaintext)\s+(?:http|traffic|connections?|transport|channel)\b)"
        ),
        severity="warning",
        hint="say which connections are encrypted and which are not",
    ),
    _OpposingRule(
        kind="authentication",
        left=_rx(
            r"\b(no\s+(?:authentication|auth|login)"
            r"|unauthenticated"
            r"|without\s+(?:any\s+)?authentication"
            r"|anonymous\s+access"
            r"|(?:authentication|auth|login)\s+is\s+not\s+required)\b"
        ),
        right=_rx(
            r"\b(oauth\s?2?(?:\.0)?|openid(?:\s+connect)?|oidc|jwts?|saml|sso|"
            r"api[\s_-]?keys?|bearer\s+tokens?|mfa|2fa|basic\s+auth|session\s+cookies?)\b"
        ),
        severity="warning",
        hint="say which components require authentication and which do not",
    ),
    _OpposingRule(
        kind="exposure",
        left=_rx(
            r"\b(internet[\s-]facing"
            r"|publicly\s+(?:accessible|exposed|reachable|available)"
            r"|public[\s-](?:facing|endpoint|internet)"
            r"|(?:exposed|open)\s+to\s+the\s+internet)\b"
        ),
        right=_rx(
            r"\b(internal[\s-]only"
            r"|only\s+(?:accessible|reachable|exposed|available)\s+(?:from|on|within|inside|via)\s+"
            r"(?:the\s+)?(?:internal|private|corporate|vpn|vpc|intranet)"
            r"|not\s+(?:exposed|accessible|reachable)\s+(?:to|from)\s+the\s+internet"
            r"|no\s+(?:public|internet)\s+(?:access|exposure|ingress)"
            r"|private\s+network\s+only"
            r"|intranet[\s-]only)\b"
        ),
        severity="warning",
        hint="say which components are reachable from the internet",
    ),
)

# Canonical name → pattern. A store named in one input but not another.
_DATA_STORES: dict[str, re.Pattern[str]] = {
    "PostgreSQL": _rx(r"\bpostgres(?:ql)?\b"),
    "MySQL": _rx(r"\bmysql\b"),
    "MariaDB": _rx(r"\bmariadb\b"),
    "MongoDB": _rx(r"\bmongo(?:db)?\b"),
    "Redis": _rx(r"\bredis\b"),
    "DynamoDB": _rx(r"\bdynamo(?:db)?\b"),
    "Amazon S3": _rx(r"\bs3\b"),
    "SQLite": _rx(r"\bsqlite\b"),
    "Elasticsearch": _rx(r"\belasticsearch\b"),
    "OpenSearch": _rx(r"\bopensearch\b"),
    "Cassandra": _rx(r"\bcassandra\b"),
    "Memcached": _rx(r"\bmemcached?\b"),
    "Cosmos DB": _rx(r"\bcosmos\s?db\b"),
    "Firestore": _rx(r"\bfirestore\b"),
    "BigQuery": _rx(r"\bbigquery\b"),
    "Snowflake": _rx(r"\bsnowflake\b"),
}

_SOURCE_LABEL: dict[str, str] = {
    "description": "the description",
    "assumptions": "the assumptions",
    "diagram": "a diagram",
}


def _excerpt(text: str, start: int, end: int) -> str:
    lo = max(0, start - _EXCERPT_CONTEXT)
    hi = min(len(text), end + _EXCERPT_CONTEXT)
    snippet = " ".join(text[lo:hi].split())
    return ("…" if lo > 0 else "") + snippet + ("…" if hi < len(text) else "")


def _first_match(pattern: re.Pattern[str], chunks: list[str]) -> tuple[str, re.Match[str]] | None:
    for chunk in chunks:
        m = pattern.search(chunk)
        if m:
            return chunk, m
    return None


def _sources(
    description: str, assumptions: list[str], diagrams: list[str]
) -> dict[ContradictionSource, list[str]]:
    # Each assumption is its own chunk so an excerpt never runs across two of them.
    return {"description": [description], "assumptions": assumptions, "diagram": diagrams}


def _opposing_claims(sources: dict[ContradictionSource, list[str]]) -> list[Contradiction]:
    found: list[Contradiction] = []
    for rule in _OPPOSING_RULES:
        seen_pairs: set[frozenset[str]] = set()
        for left_src, left_chunks in sources.items():
            left_hit = _first_match(rule.left, left_chunks)
            if left_hit is None:
                continue
            for right_src, right_chunks in sources.items():
                pair = frozenset((left_src, right_src))
                if right_src == left_src or pair in seen_pairs:
                    continue
                right_hit = _first_match(rule.right, right_chunks)
                if right_hit is None:
                    continue
                seen_pairs.add(pair)
                (lchunk, lm), (rchunk, rm) = left_hit, right_hit
                found.append(
                    Contradiction(
                        kind=rule.kind,
                        severity=rule.severity,
                        left=ContradictionSide(
                            source=left_src, excerpt=_excerpt(lchunk, lm.start(), lm.end())
                        ),
                        right=ContradictionSide(
                            source=right_src, excerpt=_excerpt(rchunk, rm.start(), rm.end())
                        ),
                        message=(
                            f"{_SOURCE_LABEL[left_src].capitalize()} says “{lm.group(0)}” "
                            f"but {_SOURCE_LABEL[right_src]} says “{rm.group(0)}”: {rule.hint}."
                        ),
                    )
                )
    return found


def _data_store_mismatches(sources: dict[ContradictionSource, list[str]]) -> list[Contradiction]:
    found: list[Contradiction] = []
    has_diagrams = bool(sources["diagram"])
    for name, pattern in _DATA_STORES.items():
        hits = {src: _first_match(pattern, chunks) for src, chunks in sources.items()}
        if hits["description"] is None:
            # Named in the assumptions or a diagram, never in the description.
            for src in ("assumptions", "diagram"):
                hit = hits[src]
                if hit is None:
                    continue
                chunk, m = hit
                found.append(
                    Contradiction(
                        kind="data_store",
                        severity="info",
                        left=ContradictionSide(
                            source=src, excerpt=_excerpt(chunk, m.start(), m.end())
                        ),
                        right=ContradictionSide(source="description", excerpt=""),
                        message=(
                            f"{name} is named in {_SOURCE_LABEL[src]} but not in the "
                            "description: describe what it stores, or remove it."
                        ),
                    )
                )
                break
        elif has_diagrams and hits["diagram"] is None:
            chunk, m = hits["description"]
            found.append(
                Contradiction(
                    kind="data_store",
                    severity="info",
                    left=ContradictionSide(
                        source="description", excerpt=_excerpt(chunk, m.start(), m.end())
                    ),
                    right=ContradictionSide(source="diagram", excerpt=""),
                    message=f"{name} is in the description but in none of the diagrams.",
                )
            )
    return found


# ── Mermaid node labels ───────────────────────────────────────────────────────

# Everything here runs on user-supplied diagram text, so it must run in linear
# time (CodeQL py/polynomial-redos). The patterns have no two adjacent
# quantifiers that can match the same character, and a node's shape is parsed
# by hand (_node_label) rather than by a pattern retried at every word.
_EDGE_LABEL = re.compile(r"\|[^|\n]*\|")
_WORD = re.compile(r"[\w-]+")
# Longest first, so "[[" wins over "[".
_SHAPE_OPENERS = ("[[", "[(", "((", "([", "[/", "[\\", "{{", "[", "(", "{", ">")
_SHAPE_CLOSERS = ("]]", ")]", "))", "])", "]", ")", "}")
_LABEL_END = frozenset("[](){}\n|")
_PARTICIPANT = re.compile(r"(?:participant|actor)\s+(\S+)(?:\s+as\s+(\S.*))?", re.I)
_SKIP_LINE = re.compile(
    r"^\s*(?:%%|classDef\b|class\b|style\b|linkStyle\b|click\b|subgraph\b|end\b|direction\b|note\b)",
    re.I,
)
_LABEL_NOISE = re.compile(r"<[^<>]+>|fa:fa-[\w-]+")
# Quotes and whitespace around a label, and the slashes of [/…/] and [\…\] shapes.
_LABEL_STRIP = "\"' /\\"
_STOPWORDS = frozenset({"the", "and", "for", "from", "with", "via", "into", "our"})


def _node_label(line: str, pos: int) -> tuple[str | None, int]:
    """Read a node shape at ``pos`` (just after its id): its label, and where to go on.

    ``a[Web App]`` read from just after ``a`` gives ``("Web App", 10)``. With no
    shape the label is None. With an unclosed one the scan resumes at the last
    word of the would-be label (``b`` in ``a[x --> b[Real]``): that is the only
    place a node can start, since any other shape starting inside the label
    would stop where it did and fail the same way. Skipping the rest keeps the
    whole line linear.
    """
    while pos < len(line) and line[pos] in " \t":
        pos += 1
    opener = next((o for o in _SHAPE_OPENERS if line.startswith(o, pos)), None)
    if opener is None:
        return None, pos
    start = end = pos + len(opener)
    while end < len(line) and line[end] not in _LABEL_END:
        end += 1
    closer = next((c for c in _SHAPE_CLOSERS if line.startswith(c, end)), None)
    if end == start or closer is None:
        resume = end
        while resume > start and line[resume - 1] in " \t":
            resume -= 1
        while resume > start and (line[resume - 1].isalnum() or line[resume - 1] in "_-"):
            resume -= 1
        return None, resume
    return line[start:end], end + len(closer)


def _flowchart_labels(line: str) -> list[str]:
    """Labels of the nodes declared on one flowchart line, e.g. ``a[Web App]``."""
    labels: list[str] = []
    pos = 0
    while (word := _WORD.search(line, pos)) is not None:
        pos = word.end()
        if not (word.group()[0].isalpha() or word.group()[0] == "_"):
            continue
        # Resuming past the label also keeps its words from being read as node ids.
        label, pos = _node_label(line, pos)
        if label is not None:
            labels.append(label)
    return labels


def _mermaid_labels(source: str) -> list[str]:
    """Node labels of a flowchart/graph, or participant names of a sequence diagram.

    Other diagram types return nothing: their syntax would yield noise.
    """
    lines = [ln for ln in source.splitlines() if ln.strip() and not ln.strip().startswith("%%")]
    if not lines:
        return []
    header = lines[0].strip().lower()
    labels: list[str] = []
    if header.startswith(("flowchart", "graph")):
        for line in lines[1:]:
            if _SKIP_LINE.match(line):
                continue
            labels.extend(_flowchart_labels(_EDGE_LABEL.sub(" ", line)))
    elif header.startswith("sequencediagram"):
        for line in lines[1:]:
            m = _PARTICIPANT.fullmatch(line.strip())
            if m:
                labels.append(m.group(2) or m.group(1))
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in labels:
        label = " ".join(_LABEL_NOISE.sub(" ", raw).split()).strip(_LABEL_STRIP)
        if len(label) < 2 or label.lower() in seen:
            continue
        seen.add(label.lower())
        cleaned.append(label)
    return cleaned


def _label_in_text(label: str, text_lower: str) -> bool:
    tokens = [t for t in re.findall(r"[a-z0-9]+", label.lower()) if t not in _STOPWORDS]
    significant = [t for t in tokens if len(t) >= 3]
    if not significant:
        # "DB", "UI": the whole label must appear as a word.
        return re.search(rf"\b{re.escape(label.lower())}\b", text_lower) is not None
    for token in significant:
        stem = token[:-1] if token.endswith("s") and len(token) > 3 else token
        if not re.search(rf"\b{re.escape(stem)}", text_lower):
            return False
    return True


def _diagram_nodes_missing(description: str, diagrams: list[str]) -> list[Contradiction]:
    found: list[Contradiction] = []
    description_lower = description.lower()
    seen: set[str] = set()
    for diagram in diagrams:
        for label in _mermaid_labels(diagram):
            key = label.lower()
            if key in seen:
                continue
            seen.add(key)
            # A data store is reported by the data-store rule already.
            if any(p.search(label) for p in _DATA_STORES.values()):
                continue
            if _label_in_text(label, description_lower):
                continue
            found.append(
                Contradiction(
                    kind="diagram_node",
                    severity="info",
                    left=ContradictionSide(source="diagram", excerpt=label),
                    right=ContradictionSide(source="description", excerpt=""),
                    message=f"Diagram node “{label}” is not mentioned in the description.",
                )
            )
            if len(found) >= _MAX_DIAGRAM_NODE_FINDINGS:
                return found
    return found


def find_contradictions(
    description: str, assumptions: list[str], diagrams: list[str]
) -> list[Contradiction]:
    """Run every deterministic rule over the three pre-flight inputs."""
    sources = _sources(description, assumptions, diagrams)
    return (
        _opposing_claims(sources)
        + _data_store_mismatches(sources)
        + _diagram_nodes_missing(description, diagrams)
    )


# ── LLM results ───────────────────────────────────────────────────────────────


def _normalize(text: str) -> str:
    return " ".join(text.lower().split())


def _excerpt_in_source(
    side: ContradictionSide, sources: dict[ContradictionSource, list[str]]
) -> bool:
    excerpt = _normalize(side.excerpt).strip("….\"' ")
    if not excerpt:
        return False
    return any(excerpt in _normalize(chunk) for chunk in sources[side.source])


def verify_llm_contradictions(
    items: list[Contradiction],
    description: str,
    assumptions: list[str],
    diagrams: list[str],
) -> list[Contradiction]:
    """Keep only LLM contradictions that quote what their sources really say.

    A side may be empty (an absence) but not both, and a non-empty excerpt must
    be found in the source it names: an invented quote is dropped, not shown.
    """
    sources = _sources(description, assumptions, diagrams)
    kept: list[Contradiction] = []
    for item in items:
        sides = (item.left, item.right)
        if not any(s.excerpt.strip() for s in sides):
            continue
        if all(not s.excerpt.strip() or _excerpt_in_source(s, sources) for s in sides):
            kept.append(item)
    return kept[:_MAX_LLM_FINDINGS]


def merge_contradictions(
    deterministic: list[Contradiction], llm: list[Contradiction]
) -> list[Contradiction]:
    """Deterministic results first, then LLM ones that add something new.

    An LLM item is a duplicate when a kept item has the same kind and the same
    (unordered) pair of sources, or quotes the same left excerpt.
    """
    merged = list(deterministic)
    pairs = {(c.kind, frozenset((c.left.source, c.right.source))) for c in merged}
    excerpts = {_normalize(c.left.excerpt) for c in merged if c.left.excerpt}
    for item in llm:
        pair = (item.kind, frozenset((item.left.source, item.right.source)))
        excerpt = _normalize(item.left.excerpt)
        if pair in pairs or (excerpt and excerpt in excerpts):
            continue
        merged.append(item)
        pairs.add(pair)
        if excerpt:
            excerpts.add(excerpt)
    return merged
