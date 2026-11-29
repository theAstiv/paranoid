"""Pre-flight analysis route — POST /api/analyze/

Runs description + assumptions gap analysis without requiring a threat model to
exist. Designed for the wizard, which needs to give feedback before the user
commits to a full pipeline run.
"""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends

from backend.auth.dependencies import get_current_user
from backend.config import settings
from backend.models.api import AnalyzeBundleRequest, AnalyzeBundleResponse
from backend.pipeline.pre_flight import analyze_bundle
from backend.providers import create_provider
from backend.providers.base import LLMProvider
from backend.routes._helpers import _fast_model_for, bedrock_kwargs, effort_kwargs, get_api_key
from backend.security.rate_limit import analyze_rate_limit


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/analyze", tags=["analyze"])

# The wizard waits on this call; past this the deterministic results are returned.
PRE_FLIGHT_LLM_TIMEOUT_SECONDS = 30.0


def _pre_flight_provider() -> LLMProvider:
    """The default provider on its fast model when one is configured, else the main model.

    Built here with this module's create_provider (not build_fast_provider) so one
    provider is created either way. The effort setting is for the main model only.
    """
    provider_type = settings.default_provider
    fast_model = _fast_model_for(provider_type)
    use_fast = bool(fast_model) and fast_model != settings.default_model
    model = fast_model if use_fast else settings.default_model
    return create_provider(
        provider_type=provider_type,
        model=model,
        api_key=get_api_key(provider_type),
        base_url=(settings.ollama_base_url if provider_type == "ollama" else None),
        **bedrock_kwargs(provider_type),
        **({} if use_fast else effort_kwargs(provider_type, model)),
    )


@router.post("/", response_model=AnalyzeBundleResponse)
async def analyze_description_and_assumptions(
    req: AnalyzeBundleRequest,
    # Listed first so anonymous callers are refused before they use the rate-limit bucket.
    _user: Annotated[dict, Depends(get_current_user)],
    _rate: None = Depends(analyze_rate_limit),
) -> AnalyzeBundleResponse:
    """Run pre-flight gap analysis on a description + assumptions bundle.

    Uses the system's configured default provider, on its fast model when one
    is configured. Does NOT require a threat model to exist — intended for the
    wizard so users can improve their input before committing to a full
    pipeline run.

    Returns gap lists and is_sufficient flags for both description and
    assumptions independently so the frontend can display them on separate
    wizard steps, plus contradictions across description, assumptions and
    Mermaid diagrams. The LLM gets PRE_FLIGHT_LLM_TIMEOUT_SECONDS; past that
    the deterministic results come back with ``llm_skipped="timeout"``.
    """
    provider = _pre_flight_provider()

    async with provider:
        return await analyze_bundle(
            description=req.description,
            assumptions=req.assumptions,
            provider=provider,
            diagrams=req.mermaid_diagrams,
            llm_timeout=PRE_FLIGHT_LLM_TIMEOUT_SECONDS,
        )
