"""Enums for threat modeling system."""

from enum import Enum
from typing import Literal


# Which risk-scoring scheme a model run uses. "dread" is the default (no
# behaviour change for existing models/runs); "cvss" asks the LLM for CVSS
# v3.1 base metrics instead; "both" asks for and shows both. A type alias
# rather than a formal Enum, matching the lightweight `Literal` pattern
# already used for small closed vocabularies (e.g. TechniqueRef.method).
ScoringMethod = Literal["dread", "cvss", "both"]


class StrideCategory(str, Enum):
    """STRIDE threat modeling categories."""

    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class MaestroCategory(str, Enum):
    """MAESTRO ML/AI security threat categories."""

    MODEL_SECURITY = "Model Security"
    DATA_SECURITY = "Data Security"
    LLM_SECURITY = "LLM Security"
    PRIVACY = "Privacy"
    SUPPLY_CHAIN = "Supply Chain"
    RESOURCE_ABUSE = "Resource Abuse"
    PIPELINE_SECURITY = "Pipeline Security"
    REINFORCEMENT_LEARNING = "Reinforcement Learning"
    DISTRIBUTED_ML = "Distributed ML"
    MONITORING = "Monitoring"
    INTERPRETABILITY = "Interpretability"
    AUTOML = "AutoML"
    FAIRNESS = "Fairness"


class AssetType(str, Enum):
    """Types of assets and entities in threat modeling."""

    ASSET = "Asset"
    ENTITY = "Entity"


class FlowType(str, Enum):
    """Types of flows in system architecture."""

    DATA_FLOW = "data_flow"
    CONTROL_FLOW = "control_flow"
    TRUST_BOUNDARY = "trust_boundary"


class ImpactLevel(str, Enum):
    """Threat impact assessment levels."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class LikelihoodLevel(str, Enum):
    """Threat likelihood assessment levels."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


class ThreatStatus(str, Enum):
    """Status of threats in review workflow."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    MITIGATED = "mitigated"


# A mitigated threat is still a real one: approved and mitigated threats stay in
# the RAG corpus (BB-130), and a re-run that carries either status re-embeds it.
CONFIRMED_THREAT_STATUSES = frozenset({ThreatStatus.APPROVED.value, ThreatStatus.MITIGATED.value})


class ThreatOrigin(str, Enum):
    """What produced a threat: the values `Threat.source` takes.

    `Threat.source` stays a plain str (it is hidden from providers and set only
    by trusted code); this lists the values that code sets, for filters such
    as `paranoid models review --source`.
    """

    LLM = "llm"
    RULE_ENGINE = "rule_engine"
    DEPENDENCY = "dependency"
    SEEDED = "seeded"


class ModelStatus(str, Enum):
    """Status of threat modeling runs."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    IN_REVIEW = "in_review"
    APPROVED = "approved"
    ARCHIVED = "archived"


_MODEL_STATUS_TRANSITIONS: dict[ModelStatus, set[ModelStatus]] = {
    ModelStatus.PENDING: {ModelStatus.IN_PROGRESS},
    ModelStatus.IN_PROGRESS: {ModelStatus.COMPLETED, ModelStatus.FAILED},
    ModelStatus.COMPLETED: {
        ModelStatus.IN_PROGRESS,
        ModelStatus.IN_REVIEW,
        ModelStatus.ARCHIVED,
    },
    ModelStatus.FAILED: {ModelStatus.IN_PROGRESS},
    ModelStatus.IN_REVIEW: {
        ModelStatus.APPROVED,
        ModelStatus.COMPLETED,
        ModelStatus.ARCHIVED,
    },
    ModelStatus.APPROVED: {ModelStatus.IN_REVIEW, ModelStatus.ARCHIVED},
    ModelStatus.ARCHIVED: set(),
}


def is_valid_model_status_transition(current: str, new: str) -> bool:
    """Whether a threat model may move from `current` status to `new`.

    A no-op (new == current) is always allowed. Unknown status strings are
    rejected rather than raising, since this guards a user-supplied PATCH body.
    """
    if current == new:
        return True
    try:
        return ModelStatus(new) in _MODEL_STATUS_TRANSITIONS.get(ModelStatus(current), set())
    except ValueError:
        return False


class Framework(str, Enum):
    """Threat modeling frameworks."""

    STRIDE = "STRIDE"
    MAESTRO = "MAESTRO"
    HYBRID = "HYBRID"


class Provider(str, Enum):
    """LLM provider types."""

    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    OLLAMA = "ollama"
    BEDROCK = "bedrock"


class DiagramFormat(str, Enum):
    """Supported architecture diagram formats."""

    PNG = "png"
    JPEG = "jpeg"
    MERMAID = "mermaid"


class CapabilityCategory(str, Enum):
    """What a dependency's static analysis shows it is capable of doing."""

    NETWORK = "network"
    FILESYSTEM = "filesystem"
    PROCESS = "process"
    CRYPTO = "crypto"
    DESERIALIZATION = "deserialization"
    DYNAMIC_CODE = "dynamic_code"
    NATIVE_FFI = "native_ffi"
    PERSISTENCE = "persistence"
    AUTHENTICATION = "authentication"
    ENVIRONMENT = "environment"
    BUILD_INSTALL = "build_install"


class SourceKind(str, Enum):
    """Where a dependency's scanned source came from."""

    GITHUB = "github"
    NPM_TARBALL = "npm_tarball"


class PathClass(str, Enum):
    """Classification of a file's role within a package, by path."""

    SHIPPED = "shipped"
    TEST = "test"
    EXAMPLE = "example"
    BUILD = "build"


class NotificationType(str, Enum):
    """Types of user notifications (Phase 5)."""

    COMMENT_ADDED = "comment_added"
    ASSIGNED = "assigned"
    THREAT_STATUS_CHANGED = "threat_status_changed"
    MEMBER_ADDED = "member_added"
    INVITATION_RECEIVED = "invitation_received"
    MODEL_STALE = "model_stale"
