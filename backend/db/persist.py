"""Pipeline result persistence — CLI path only.

This module is invoked by the CLI runner (cli/main.py) after a pipeline run
completes. It is NOT used by the API path: the FastAPI route in
backend/routes/models.py streams events via SSE and persists data
incrementally through _persist_pipeline_event() instead.

Single entry point: persist_pipeline_result(). Designed to be non-fatal:
any DB error is logged as a warning and does not propagate to the caller.
"""

import json
import logging

from backend.db.component_links import try_link_model_components
from backend.db.crud import (
    create_asset,
    create_attack_tree,
    create_dependency_scan,
    create_flow,
    create_test_case,
    create_threat,
    create_threat_model,
    create_threat_source,
    create_trust_boundary,
    diagram_data_to_row,
    list_assets,
    list_flows,
    replace_model_diagrams,
    update_threat_model,
    update_threat_model_status,
    update_usage_summary,
)
from backend.db.maestro_tags import try_tag_model_assets
from backend.db.versions import try_create_version
from backend.deps.analyze import dependency_scan_rows
from backend.models.dependencies import DependencyContext
from backend.models.enums import Framework
from backend.models.extended import AttackTree, DiagramData, TestSuite
from backend.models.state import AssetsList, FlowsList, ThreatsList
from backend.pipeline.confidence import score_threat_confidence
from backend.providers.usage import merge_run_usage
from backend.scoring.cvss31 import to_vector_string


logger = logging.getLogger(__name__)


async def persist_pipeline_result(
    title: str,
    description: str,
    provider: str,
    model_name: str,
    framework: Framework,
    iterations_completed: int,
    assets: AssetsList | None,
    flows: FlowsList | None,
    threats: ThreatsList | None,
    attack_trees: dict[str, AttackTree] | None = None,
    test_suites: dict[str, TestSuite] | None = None,
    gap_summaries: list[str] | None = None,
    dependency_context: DependencyContext | None = None,
    usage_summary: dict | None = None,
    scoring_method: str = "dread",
    diagrams: list[DiagramData] | None = None,
) -> str | None:
    """Persist all pipeline artifacts from a run to SQLite.

    Writes in dependency order: threat_model → assets → flows →
    trust_boundaries → threat_sources → threats → attack_trees → test_cases →
    dependency_scans → model_diagrams. Sets model status to "completed" on
    success and saves the content as the model's version 1.

    Non-fatal: any exception is caught and logged — the caller always
    receives either a model_id string or None on failure.

    Args:
        title: Short label for this model (e.g. input filename stem)
        description: Full system description text
        provider: LLM provider name ("anthropic" | "openai" | "ollama")
        model_name: Model identifier string
        framework: STRIDE or MAESTRO
        iterations_completed: Number of pipeline iterations that ran
        assets: Extracted assets, or None if extraction failed
        flows: Extracted flows and trust boundaries, or None
        threats: Final merged threat list, or None
        attack_trees: Map of synthetic threat index → AttackTree (from --enrich), or None
        test_suites: Map of synthetic threat index → TestSuite (from --enrich), or None
        dependency_context: Dependency capability analysis, or None
        usage_summary: The COMPLETE event's data.usage (a RunUsage dict) — the
            CLI's run never has a saved threat_models row while it's running
            (see PipelineRunner's persist_usage), so the per-step audit rows
            never get written; this is the one summary field that still
            reaches the model once it's saved, for the Results page's "Run
            summary" card.
        scoring_method: "dread" | "cvss" | "both" — the scheme this run was
            configured with (see PipelineConfig.scoring_method). Only
            affects which score the pipeline computed; persisted here so
            Results/exports know which badge(s) to show.
        diagrams: Diagrams loaded via --diagram/-d, if any. The CLI never
            persisted these before 5a-1 — a model run from the CLI now shows
            its diagrams on the Results page like a web-uploaded one does.

    Returns:
        model_id string on success, None on failure
    """
    try:
        model_id = await _persist(
            title=title,
            description=description,
            provider=provider,
            model_name=model_name,
            framework=framework,
            iterations_completed=iterations_completed,
            assets=assets,
            flows=flows,
            threats=threats,
            attack_trees=attack_trees,
            test_suites=test_suites,
            gap_summaries=gap_summaries,
            dependency_context=dependency_context,
            usage_summary=usage_summary,
            scoring_method=scoring_method,
            diagrams=diagrams,
        )
        logger.info(f"Persisted pipeline result: model_id={model_id}")
        return model_id
    except Exception as e:
        logger.warning(f"Failed to persist pipeline result (non-fatal): {e}")
        return None


async def _persist(
    title: str,
    description: str,
    provider: str,
    model_name: str,
    framework: Framework,
    iterations_completed: int,
    assets: AssetsList | None,
    flows: FlowsList | None,
    threats: ThreatsList | None,
    attack_trees: dict[str, AttackTree] | None = None,
    test_suites: dict[str, TestSuite] | None = None,
    gap_summaries: list[str] | None = None,
    dependency_context: DependencyContext | None = None,
    usage_summary: dict | None = None,
    scoring_method: str = "dread",
    diagrams: list[DiagramData] | None = None,
) -> str:
    """Internal persistence logic — raises on failure."""
    model_id = await create_threat_model(
        title=title,
        description=description,
        provider=provider,
        model=model_name,
        framework=framework.value,
        iteration_count=iterations_completed,
        scoring_method=scoring_method,
    )

    if assets:
        for asset in assets.assets:
            await create_asset(
                model_id=model_id,
                asset_type=asset.type.value,
                name=asset.name,
                description=asset.description,
            )
        logger.debug(f"Persisted {len(assets.assets)} assets")

    if flows:
        for flow in flows.data_flows:
            await create_flow(
                model_id=model_id,
                flow_type="data",
                flow_description=flow.flow_description,
                source_entity=flow.source_entity,
                target_entity=flow.target_entity,
            )

        for boundary in flows.trust_boundaries:
            await create_trust_boundary(
                model_id=model_id,
                purpose=boundary.purpose,
                source_entity=boundary.source_entity,
                target_entity=boundary.target_entity,
            )

        for source in flows.threat_sources:
            await create_threat_source(
                model_id=model_id,
                category=source.category,
                description=source.description,
                example=source.example,
            )

        logger.debug(
            f"Persisted {len(flows.data_flows)} flows, "
            f"{len(flows.trust_boundaries)} trust boundaries, "
            f"{len(flows.threat_sources)} threat sources"
        )

    # Fetch persisted assets/flows as dicts for confidence scoring — mirrors
    # the web API path in backend/routes/models.py:_persist_pipeline_event().
    assets_dicts = await list_assets(model_id) if assets else []
    flows_dicts = await list_flows(model_id) if flows else []

    # threat_db_ids maps synthetic index → real DB UUID so attack trees and
    # test suites (keyed by str(i)) can be saved against the correct threat.
    threat_db_ids: list[str] = []
    if threats:
        for threat in threats.threats:
            dread_damage = None
            dread_reproducibility = None
            dread_exploitability = None
            dread_affected_users = None
            dread_discoverability = None
            dread_score = None

            if threat.dread:
                dread_damage = threat.dread.damage
                dread_reproducibility = threat.dread.reproducibility
                dread_exploitability = threat.dread.exploitability
                dread_affected_users = threat.dread.affected_users
                dread_discoverability = threat.dread.discoverability
                dread_score = threat.dread.score

            confidence = score_threat_confidence(threat, assets_dicts, flows_dicts, description)

            cvss_vector = to_vector_string(threat.cvss) if threat.cvss else None

            threat_db_id = await create_threat(
                model_id=model_id,
                name=threat.name,
                description=threat.description,
                target=threat.target,
                impact=threat.impact,
                likelihood=threat.likelihood,
                mitigations=threat.mitigations,
                stride_category=threat.stride_category.value if threat.stride_category else None,
                maestro_category=(
                    threat.maestro_category.value if threat.maestro_category else None
                ),
                dread_score=dread_score,
                dread_damage=dread_damage,
                dread_reproducibility=dread_reproducibility,
                dread_exploitability=dread_exploitability,
                dread_affected_users=dread_affected_users,
                dread_discoverability=dread_discoverability,
                iteration_number=threat.iteration_number or 1,
                source=threat.source,
                confidence=confidence,
                dependency_ref=(
                    threat.dependency_ref.model_dump() if threat.dependency_ref else None
                ),
                attack_techniques=(
                    [t.model_dump() for t in threat.attack_techniques]
                    if threat.attack_techniques
                    else None
                ),
                cvss_vector=cvss_vector,
                cvss_score=threat.cvss_score,
                cvss_severity=threat.cvss_severity,
            )
            threat_db_ids.append(threat_db_id)

        logger.debug(f"Persisted {len(threats.threats)} threats")

    await try_link_model_components(model_id)
    await try_tag_model_assets(model_id)

    if dependency_context:
        rows = dependency_scan_rows(dependency_context)
        for package, version, analysis in rows:
            await create_dependency_scan(
                model_id=model_id,
                package=package,
                version=version,
                source_mode=dependency_context.source_mode,
                analysis=analysis,
            )
        logger.debug(
            "Persisted %d dependency scans (%d declared dependencies skipped)",
            len(rows),
            len(dependency_context.skipped),
        )

    if attack_trees and threat_db_ids:
        saved = 0
        for idx_str, tree in attack_trees.items():
            idx = int(idx_str)
            if idx < len(threat_db_ids):
                await create_attack_tree(
                    threat_id=threat_db_ids[idx],
                    mermaid_source=tree.mermaid_source,
                )
                saved += 1
        logger.debug(f"Persisted {saved} attack trees")

    if test_suites and threat_db_ids:
        saved = 0
        for idx_str, suite in test_suites.items():
            idx = int(idx_str)
            if idx < len(threat_db_ids):
                await create_test_case(
                    threat_id=threat_db_ids[idx],
                    gherkin_source=suite.gherkin_source,
                )
                saved += 1
        logger.debug(f"Persisted {saved} test cases")

    if gap_summaries:
        await update_threat_model(model_id, gap_summaries=json.dumps(gap_summaries))

    if usage_summary:
        # Merged like the web COMPLETE handler does; a new model has nothing to merge into.
        await update_usage_summary(
            model_id, lambda current: merge_run_usage(current, usage_summary)
        )

    if diagrams:
        await replace_model_diagrams(model_id, [diagram_data_to_row(d) for d in diagrams])
        logger.debug(f"Persisted {len(diagrams)} diagram(s)")

    await update_threat_model_status(model_id, "completed")
    # v1 of the new model; a failure here is logged and leaves the model as saved.
    await try_create_version(model_id, "run")
    return model_id
