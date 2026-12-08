"""Extended Pydantic models for Paranoid-specific functionality."""

from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field, SecretStr, model_validator

from backend.models.enums import (
    DiagramFormat,
    Framework,
    ImpactLevel,
    LikelihoodLevel,
    MaestroCategory,
    ModelStatus,
    Provider,
    StrideCategory,
    ThreatStatus,
)
from backend.models.state import CvssVector, DreadScore


class MaestroThreat(BaseModel):
    """Model for ML/AI-specific threats using MAESTRO framework."""

    name: Annotated[str, Field(description="The name of the ML/AI threat")]
    maestro_category: Annotated[
        MaestroCategory,
        Field(description="The MAESTRO category of the threat"),
    ]
    description: Annotated[
        str,
        Field(description="Detailed description of the ML/AI threat"),
    ]
    target: Annotated[str, Field(description="The target ML component or pipeline")]
    impact: Annotated[ImpactLevel, Field(description="Impact level")]
    likelihood: Annotated[LikelihoodLevel, Field(description="Likelihood level")]
    mitigations: Annotated[
        list[str],
        Field(description="List of ML-specific mitigations", min_length=2),
    ]


class HybridThreat(BaseModel):
    """Model for threats that span both STRIDE and MAESTRO frameworks."""

    name: Annotated[str, Field(description="The name of the threat")]
    stride_category: Annotated[
        StrideCategory | None,
        Field(description="Optional STRIDE category"),
    ] = None
    maestro_category: Annotated[
        MaestroCategory | None,
        Field(description="Optional MAESTRO category"),
    ] = None
    description: Annotated[str, Field(description="Detailed threat description")]
    target: Annotated[str, Field(description="The target of the threat")]
    impact: Annotated[ImpactLevel, Field(description="Impact level")]
    likelihood: Annotated[LikelihoodLevel, Field(description="Likelihood level")]
    dread: Annotated[
        DreadScore | None,
        Field(description="Optional DREAD scoring"),
    ] = None
    cvss: Annotated[
        CvssVector | None,
        Field(description="Optional CVSS v3.1 base metrics"),
    ] = None
    mitigations: Annotated[
        list[str],
        Field(description="List of mitigations", min_length=2),
    ]


class AttackTree(BaseModel):
    """Model for attack tree visualization."""

    threat_name: Annotated[str, Field(description="Name of the threat")]
    mermaid_source: Annotated[
        str,
        Field(description="Mermaid.js graph definition for attack tree"),
    ]


class TestCase(BaseModel):
    """Model for BDD-style security test cases."""

    threat_name: Annotated[str, Field(description="Name of the threat")]
    gherkin_source: Annotated[
        str,
        Field(description="Gherkin/BDD format test case"),
    ]


class TestSuite(BaseModel):
    """Model for a complete test suite (collection of test cases)."""

    feature: Annotated[str, Field(description="Feature being tested")]
    gherkin_source: Annotated[
        str,
        Field(description="Complete Gherkin feature file with scenarios"),
    ]


class CodeDependency(BaseModel):
    """A resolved direct callee of a symbol (context-link ``extract``)."""

    name: Annotated[str, Field(description="Callee name")]
    kind: Annotated[str, Field(description="Symbol kind, e.g. function, method")] = ""
    file: Annotated[str, Field(description="File the callee is defined in")] = ""
    start_line: Annotated[int, Field(description="1-based first line in that file")] = 0
    end_line: Annotated[int, Field(description="1-based last line in that file")] = 0


class CodeSymbol(BaseModel):
    """A symbol whose text is part of a CodeFile's content."""

    name: Annotated[str, Field(description="Symbol name")]
    kind: Annotated[str, Field(description="Symbol kind, e.g. function, class")] = ""
    start_line: Annotated[int, Field(description="1-based first line in the source file")] = 0
    end_line: Annotated[int, Field(description="1-based last line in the source file")] = 0
    dependencies: Annotated[
        list[CodeDependency],
        Field(description="Direct callees, listed even when their code did not fit"),
    ] = []


class CodeRoute(BaseModel):
    """An HTTP route definition found in the code: part of the attack surface."""

    method: Annotated[str, Field(description="HTTP method, or ALL")]
    path: Annotated[str, Field(description="Route path as written")]
    handler: Annotated[str | None, Field(description="Handler symbol, if linked")] = None
    file: Annotated[str, Field(description="File the route is registered in")] = ""
    line: Annotated[int, Field(description="1-based line of the registration")] = 0
    framework: Annotated[str | None, Field(description="e.g. fastapi, express")] = None


class CodeFile(BaseModel):
    """Model for a single code file from context-link."""

    path: Annotated[str, Field(description="File path relative to repository root")]
    content: Annotated[str, Field(description="File content")]
    language: Annotated[str | None, Field(description="Programming language")] = None
    tier: Annotated[
        Literal["code", "skeleton"] | None,
        Field(description="code = full symbol bodies, skeleton = signatures only"),
    ] = None
    symbols: Annotated[
        list[CodeSymbol],
        Field(description="Symbols in content, with source line numbers"),
    ] = []


class CodeContext(BaseModel):
    """Model for code context extracted by context-link."""

    repository: Annotated[str, Field(description="Repository name or path")]
    files: Annotated[
        list[CodeFile],
        Field(description="List of relevant code files"),
    ]
    summary: Annotated[
        str | None,
        Field(description="Optional summary of the codebase"),
    ] = None
    routes: Annotated[
        list[CodeRoute],
        Field(description="HTTP routes defined in the code (entry points)"),
    ] = []


class CodeSummary(BaseModel):
    """Condensed code context for downstream pipeline nodes.

    Produced by summarize_code() node, this provides a ~2KB security-focused
    summary of the codebase for use in asset extraction, flow analysis, threat
    generation, and gap analysis steps.
    """

    tech_stack: Annotated[
        list[str],
        Field(description="Languages, frameworks, libraries, infrastructure"),
    ]
    entry_points: Annotated[
        list[str],
        Field(description="HTTP routes, API endpoints, CLI commands, queue consumers"),
    ]
    auth_patterns: Annotated[
        list[str],
        Field(description="Authentication and authorization mechanisms observed in code"),
    ]
    data_stores: Annotated[
        list[str],
        Field(description="Databases, caches, file storage, message queues"),
    ]
    external_dependencies: Annotated[
        list[str],
        Field(description="Third-party APIs, services, SDKs called by the code"),
    ]
    security_observations: Annotated[
        list[str],
        Field(description="Security-relevant findings from code review"),
    ]
    raw_summary: Annotated[
        str,
        Field(description="150-200 word free-text summary of security posture"),
    ]


class ImageContent(BaseModel):
    """Image content for vision API calls (RULES.md: all pipeline data as Pydantic).

    Passed to LLM providers for vision-enabled models (Claude/GPT-4 with vision).
    """

    data: Annotated[str, Field(description="Base64-encoded image data")]
    media_type: Annotated[
        str,
        Field(description="MIME type: image/png or image/jpeg"),
    ]
    source: Annotated[
        str,
        Field(description="Original file path (for error messages and logging)"),
    ]


class DiagramData(BaseModel):
    """Architecture diagram data for threat modeling.

    Supports PNG/JPG images (vision API) and Mermaid text files (parsed by LLM).
    Loaded once at CLI, passed through all 5 pipeline nodes. A model may hold
    1-5 of these (see backend/image/validation.py's MAX_DIAGRAMS).
    """

    format: Annotated[
        DiagramFormat,
        Field(description="Diagram format: png, jpeg, or mermaid"),
    ]
    source_path: Annotated[
        str,
        Field(description="Original file path"),
    ]
    name: Annotated[
        str,
        Field(description="Display name for this diagram; defaults to the file stem"),
    ] = ""

    # For PNG/JPG images (vision API input)
    base64_data: Annotated[
        str | None,
        Field(description="Base64-encoded image for vision API"),
    ] = None
    media_type: Annotated[
        str | None,
        Field(description="MIME type for images: image/png or image/jpeg"),
    ] = None
    size_bytes: Annotated[
        int | None,
        Field(description="File size in bytes (for validation)"),
    ] = None

    # For Mermaid .mmd files (text input)
    mermaid_source: Annotated[
        str | None,
        Field(description="Raw Mermaid syntax (Claude/GPT-4 parse natively)"),
    ] = None

    @model_validator(mode="after")
    def _check_format_fields(self) -> "DiagramData":
        if self.format in (DiagramFormat.PNG, DiagramFormat.JPEG):
            if not self.base64_data or not self.media_type:
                raise ValueError(
                    f"DiagramData with format={self.format.value} requires "
                    "base64_data and media_type"
                )
        elif self.format == DiagramFormat.MERMAID:
            if not self.mermaid_source or not self.mermaid_source.strip():
                raise ValueError(
                    "DiagramData with format=mermaid requires a non-empty mermaid_source"
                )
        if not self.name:
            self.name = Path(self.source_path).stem or "diagram"
        return self


class StrideComponentDescription(BaseModel):
    """Structured STRIDE component description from template."""

    name: Annotated[str, Field(description="Name of the component")]
    purpose: Annotated[str, Field(description="Brief explanation of what the component does")]
    technology_stack: Annotated[
        dict[str, list[str]],
        Field(description="Technology stack details (languages, frameworks, libraries, etc.)"),
    ]
    interfaces: Annotated[
        dict[str, list[str]],
        Field(description="Inbound and outbound interfaces/protocols"),
    ]
    data_handled: Annotated[
        dict[str, list[str]],
        Field(description="Sensitive data types and storage mechanisms"),
    ]
    trust_level: Annotated[
        dict[str, str | list[str]],
        Field(description="Trust level details (internal/external, auth/authz)"),
    ]
    dependencies: Annotated[
        list[str],
        Field(description="External dependencies"),
    ]
    source_text: Annotated[
        str,
        Field(description="The tagged block as written; what the prompt carries"),
    ] = ""


class MaestroComponentDescription(BaseModel):
    """Structured MAESTRO component description from template."""

    name: Annotated[str, Field(description="Name of the AI component, agent, or pipeline stage")]
    mission_alignment: Annotated[
        dict[str, str],
        Field(description="Operational mission, autonomy level, decision authority"),
    ]
    agent_profile: Annotated[
        dict[str, str | list[str]],
        Field(description="Model(s) used, hosting, modalities, tool access, memory/state"),
    ]
    technology_stack: Annotated[
        dict[str, list[str]],
        Field(
            description="Orchestration framework, languages, infrastructure, supporting services"
        ),
    ]
    assets: Annotated[
        dict[str, list[str]],
        Field(description="Data assets, model assets, operational assets"),
    ]
    actors: Annotated[
        dict[str, list[str]],
        Field(description="Human principals, AI agents/sub-agents, external systems"),
    ]
    interfaces: Annotated[
        dict[str, list[str]],
        Field(description="Inbound and outbound interfaces"),
    ]
    trust_boundaries: Annotated[
        dict[str, str | list[str]],
        Field(description="Trust level, agent trust chain, human override, auth/authz"),
    ]
    dependencies: Annotated[
        list[str],
        Field(description="External dependencies"),
    ]
    source_text: Annotated[
        str,
        Field(description="The tagged block as written; what the prompt carries"),
    ] = ""


class StrideAssumptions(BaseModel):
    """Structured STRIDE assumptions from template."""

    security_controls: Annotated[
        list[str],
        Field(description="Security controls already in place"),
    ]
    in_scope: Annotated[
        list[str],
        Field(description="Areas considered in-scope"),
    ]
    out_of_scope: Annotated[
        list[str],
        Field(description="Areas considered out-of-scope"),
    ]
    constraints: Annotated[
        list[str],
        Field(description="Known constraints or limitations"),
    ]
    operational_considerations: Annotated[
        list[str],
        Field(description="Development or operational considerations"),
    ]
    focus_areas: Annotated[
        list[str],
        Field(description="Threat modeling focus areas"),
    ]
    source_text: Annotated[
        str,
        Field(description="The tagged block as written; what the prompt carries"),
    ] = ""


class MaestroAssumptions(BaseModel):
    """Structured MAESTRO assumptions from template."""

    mission_constraints: Annotated[
        list[str],
        Field(description="Mission-level constraints"),
    ]
    security_controls: Annotated[
        list[str],
        Field(description="Security controls already in place"),
    ]
    ai_specific_controls: Annotated[
        list[str],
        Field(description="AI-specific controls in place"),
    ]
    in_scope: Annotated[
        list[str],
        Field(description="Areas considered in-scope"),
    ]
    out_of_scope: Annotated[
        list[str],
        Field(description="Areas considered out-of-scope"),
    ]
    constraints: Annotated[
        list[str],
        Field(description="Known constraints or limitations"),
    ]
    agentic_considerations: Annotated[
        list[str],
        Field(description="Agentic/AI-specific considerations"),
    ]
    operational_considerations: Annotated[
        list[str],
        Field(description="Development or operational considerations"),
    ]
    focus_areas: Annotated[
        list[str],
        Field(description="Threat modeling focus areas"),
    ]
    source_text: Annotated[
        str,
        Field(description="The tagged block as written; what the prompt carries"),
    ] = ""


class ThreatModelConfig(BaseModel):
    """Configuration for a threat modeling run."""

    title: Annotated[str, Field(description="Title of the threat model")]
    description: Annotated[
        str,
        Field(description="System description or architecture details"),
    ]
    framework: Annotated[
        Framework,
        Field(description="Threat modeling framework to use"),
    ] = Framework.STRIDE
    has_ai_components: Annotated[
        bool,
        Field(
            description="Whether the system has AI/ML components (triggers MAESTRO alongside STRIDE)"
        ),
    ] = False
    provider: Annotated[Provider, Field(description="LLM provider")]
    model: Annotated[str, Field(description="Specific model identifier")]
    iteration_count: Annotated[
        int,
        Field(ge=1, le=15, description="Number of iterative refinement passes"),
    ] = 3
    temperature: Annotated[
        float,
        Field(ge=0.0, le=1.0, description="LLM temperature"),
    ] = 0.0


class ThreatModelResult(BaseModel):
    """Complete result of a threat modeling run."""

    id: str
    config: ThreatModelConfig
    status: ModelStatus
    summary: str | None = None
    assets: list[dict] = []
    flows: list[dict] = []
    threats: list[dict] = []
    attack_trees: list[AttackTree] = []
    test_cases: list[TestCase] = []
    iterations_completed: int = 0
    created_at: datetime
    updated_at: datetime
    duration_ms: int | None = None
    total_tokens: int | None = None


VersionKind = Literal["run", "extract", "imported"]


class SnapshotRunConfig(BaseModel):
    """How the run (or extract) that produced a model version was configured."""

    provider: str | None = None
    model: str | None = None
    framework: str | None = None
    iterations: int | None = None
    iterations_completed: int | None = None
    temperature: float | None = None
    scoring_method: str | None = None
    has_ai_components: bool | None = None


class SnapshotDiagram(BaseModel):
    """An input diagram as it was when the version was written (content hashed, not copied)."""

    id: str
    name: str
    kind: str
    sha256: str


class ModelSnapshot(BaseModel):
    """A model version's frozen content (threat_model_versions.snapshot).

    Threat, asset, flow and boundary entries are the rows as the CRUD list
    helpers return them, so a snapshot and the live tables diff the same way.
    comments are the threads on the snapshot's threats (with the author's
    username and display name), kept so a re-run that drops a threat, and its
    comment rows, leaves the discussion readable in the version (A6, D6).

    summary is the run's or extract's system summary, and cache_keys the
    cache keys of the steps that produced summary and code_summary, by step
    name. The next Re-run reuses an output whose key still matches (A7, D7).
    """

    schema_version: int = 1
    threats: list[dict] = []
    comments: list[dict] = []
    assets: list[dict] = []
    flows: list[dict] = []
    trust_boundaries: list[dict] = []
    gap_summaries: list[str] = []
    code_summary: dict | None = None
    usage_summary: dict | None = None
    assumptions: list[str] = []
    run_config: SnapshotRunConfig = Field(default_factory=SnapshotRunConfig)
    diagrams: list[SnapshotDiagram] = []
    diagrams_hash: str | None = None
    summary: str | None = None
    cache_keys: dict[str, str] = {}
    # What the run behind this version carried from an earlier one (A6):
    # {"from_version", "decisions", "matched"}. None for extracts, imports,
    # first runs and versions saved before this field existed.
    carried_review: dict | None = None


class ReusableOutputs(BaseModel):
    """A previous version's summarize / summarize_code outputs, offered to a Re-run (A7).

    The runner reuses an output only when the cache key it computes for the
    step equals the one stored with that output in ``cache_keys``.
    """

    from_version: int
    summary: str | None = None
    code_summary: CodeSummary | None = None
    cache_keys: dict[str, str] = {}


class ExportConfig(BaseModel):
    """Configuration for exporting threat models."""

    model_id: Annotated[str, Field(description="Threat model ID to export")]
    format: Annotated[
        str,
        Field(description="Export format: pdf, json, markdown, sarif"),
    ]
    include_attack_trees: Annotated[
        bool,
        Field(description="Include attack tree visualizations"),
    ] = True
    include_test_cases: Annotated[
        bool,
        Field(description="Include BDD test cases"),
    ] = True
    status_filter: Annotated[
        ThreatStatus | None,
        Field(description="Optional filter by threat status"),
    ] = None


# Status values emitted by the clone/index manager (Task 5). Kept here with
# the model so a future v2 can't silently introduce a value the route
# consumers don't know about.
SourceStatus = Literal["queued", "cloning", "indexing", "ready", "failed"]


class CodeSource(BaseModel):
    """Public view of a code_sources row.

    Used for both list (``GET /api/sources``) and detail
    (``GET /api/sources/{id}``) — identical shape. The raw PAT ciphertext
    is never serialised; callers get ``has_pat: bool`` and
    ``pat_last_used_at`` so the UI can render "last used 2h ago" without
    leaking the credential.
    """

    id: str
    name: str
    git_url: str
    ref: str | None = None
    has_pat: bool
    pat_last_used_at: str | None = None
    last_indexed_at: str | None = None
    last_index_status: SourceStatus | None = None
    last_index_error: str | None = None
    resolved_sha: str | None = None
    project_id: str | None = None
    created_at: str
    updated_at: str


class MoveCodeSourceRequest(BaseModel):
    """PATCH /api/sources/{id} body: move a source to another project."""

    project_id: Annotated[str, Field(min_length=1)]


class CreateCodeSourceRequest(BaseModel):
    """POST /api/sources body. ``id`` is server-generated and cannot be
    supplied by the client — reserved so a future multi-user build can't
    be tricked into letting callers pick arbitrary IDs."""

    name: Annotated[str, Field(min_length=1, max_length=200)]
    git_url: Annotated[str, Field(min_length=1)]
    ref: str | None = None
    pat: SecretStr | None = None
    project_id: Annotated[
        str | None,
        Field(description="Project that owns the source; defaults to the Default Project"),
    ] = None
