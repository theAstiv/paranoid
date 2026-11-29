"""Models command - list and inspect saved threat models from SQLite."""

import json
from pathlib import Path

import click

from backend.models.enums import ModelStatus, ThreatOrigin, ThreatStatus
from cli.async_runner import run_async
from cli.commands.model_versions import diff_versions, list_versions
from cli.errors import CLIError


def _short_id(model_id: str) -> str:
    """Return first 8 characters of a UUID for display."""
    return model_id[:8]


def _format_date(iso_str: str) -> str:
    """Format ISO timestamp to human-readable date."""
    if not iso_str:
        return "unknown"
    # ISO string: 2026-04-01T14:32:00.000000
    return iso_str[:16].replace("T", " ")


def _category_from_row(row: dict) -> str:  # type: ignore[type-arg]
    """Return stride_category or maestro_category from a DB threat row."""
    return row.get("stride_category") or row.get("maestro_category") or "Unknown"


@click.group()
def models() -> None:
    """List and inspect saved threat models.

    Examples:

        \b
        # List recent threat models
        paranoid models list

        \b
        # Show threats for a model (partial ID works)
        paranoid models show a1b2c3d4

        \b
        # Export a saved model to Markdown
        paranoid models export a1b2c3d4 --format markdown -o report.md

        \b
        # Delete a saved model (prompts for confirmation)
        paranoid models delete a1b2c3d4

        \b
        # Prune old or failed models in bulk
        paranoid models prune --older-than 30
        paranoid models prune --status failed --yes

        \b
        # List a model's saved versions and compare two of them
        paranoid models versions a1b2c3d4
        paranoid models diff a1b2c3d4 --from 1 --to 2
    """
    pass


@models.command(name="list")
@click.option(
    "--limit",
    "-n",
    type=click.IntRange(1, 200),
    default=20,
    help="Maximum number of models to show (default: 20)",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Output as JSON",
)
def list_models(limit: int, as_json: bool) -> None:
    """List saved threat models, most recent first.

    Examples:

        \b
        paranoid models list
        paranoid models list --limit 50
        paranoid models list --json
    """
    try:
        run_async(_list_models_async(limit=limit, as_json=as_json))
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _list_models_async(limit: int, as_json: bool) -> None:
    from backend.db import crud

    models = await crud.list_threat_models(limit=limit)

    if as_json:
        click.echo(json.dumps(models, indent=2))
        return

    if not models:
        click.echo()
        click.secho("No threat models found.", fg="yellow")
        click.echo("Run a threat model first:")
        click.echo("  paranoid run system.md")
        click.echo()
        return

    click.echo()
    # Header
    click.secho(
        f"  {'ID':<10}  {'Title':<20}  {'Framework':<9}  {'Threats':>7}  {'Status':<10}  Date",
        fg="cyan",
        bold=True,
    )
    click.secho("  " + "-" * 72, fg="white")

    for m in models:
        short = _short_id(m["id"])
        title = (m["title"] or "")[:20]
        framework = (m["framework"] or "")[:9]
        threat_count = m.get("threat_count") or 0
        status = m.get("status") or "unknown"
        date = _format_date(m.get("created_at", ""))

        status_color = "green" if status == "completed" else "yellow"
        click.echo(
            f"  {short:<10}  {title:<20}  {framework:<9}  {threat_count:>7}  "
            + click.style(f"{status:<10}", fg=status_color)
            + f"  {date}"
        )

    click.echo()
    click.secho(
        f"  {len(models)} model(s) shown. Use 'paranoid models show <id>' to inspect.", fg="white"
    )
    click.echo()


@models.command()
@click.argument("model_id")
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Output threats as JSON",
)
@click.option(
    "--mitigations/--no-mitigations",
    default=True,
    help="Show or hide mitigations (default: show)",
)
def show(model_id: str, as_json: bool, mitigations: bool) -> None:
    """Show threats for a saved model.

    MODEL_ID can be a full UUID or a unique prefix (e.g. 'a1b2c3d4').

    Examples:

        \b
        paranoid models show a1b2c3d4
        paranoid models show a1b2c3d4 --json
        paranoid models show a1b2c3d4 --no-mitigations
    """
    try:
        run_async(
            _show_model_async(model_id=model_id, as_json=as_json, show_mitigations=mitigations)
        )
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _show_model_async(model_id: str, as_json: bool, show_mitigations: bool) -> None:
    from backend.db import crud

    # Resolve full or prefix ID
    if len(model_id) == 36:
        # Looks like a full UUID — try exact match first
        model = await crud.get_threat_model(model_id)
    else:
        try:
            model = await crud.find_threat_model_by_prefix(model_id)
        except ValueError as e:
            raise CLIError(str(e)) from e

    if model is None:
        raise CLIError(
            f"No threat model found matching '{model_id}'.\n"
            "Run 'paranoid models list' to see available models."
        )

    threats = await crud.list_threats(model["id"])

    if as_json:
        click.echo(json.dumps({"model": model, "threats": threats}, indent=2))
        return

    click.echo()
    click.secho(f"  Threat Model: {model.get('title', 'untitled')}", fg="cyan", bold=True)
    click.secho("  " + "=" * 60, fg="white")
    click.echo(f"  ID:           {model['id']}")
    click.echo(f"  Framework:    {model.get('framework', 'unknown')}")
    click.echo(f"  Provider:     {model.get('provider', 'unknown')}")
    click.echo(f"  Status:       {model.get('status', 'unknown')}")
    click.echo(f"  Iterations:   {model.get('iteration_count', 0)}")
    click.echo(f"  Threats:      {len(threats)}")
    click.echo(f"  Created:      {_format_date(model.get('created_at', ''))}")
    click.echo()

    if not threats:
        click.secho("  No threats recorded.", fg="yellow")
        click.echo()
        return

    click.secho("  THREATS", fg="cyan", bold=True)
    click.secho("  " + "-" * 60, fg="white")

    for i, threat in enumerate(threats, 1):
        name = threat.get("name", "unnamed")
        category = threat.get("stride_category") or threat.get("maestro_category") or "—"
        target = threat.get("target") or "—"
        impact = threat.get("impact") or "—"
        likelihood = threat.get("likelihood") or "—"
        status = threat.get("status") or "pending"
        dread = threat.get("dread_score")

        status_color = (
            "green" if status == "accepted" else "red" if status == "rejected" else "white"
        )

        click.echo()
        click.echo(
            f"  [{i}] "
            + click.style(name, bold=True)
            + click.style(f"  ({category})", fg="cyan")
            + "  "
            + click.style(status, fg=status_color)
        )
        click.echo(
            f"      Target: {target}  |  Impact: {impact}  |  Likelihood: {likelihood}", nl=False
        )
        if dread is not None:
            click.echo(f"  |  DREAD: {dread:.1f}")
        else:
            click.echo()

        source = threat.get("source") or "llm"
        confidence = threat.get("confidence")
        conf_str = f"{confidence:.2f}" if confidence is not None else "—"
        click.echo(f"      Source: {source}  |  Confidence: {conf_str}")

        if show_mitigations and threat.get("mitigations"):
            mitig_list = threat["mitigations"]
            if isinstance(mitig_list, str):
                import json as _json

                try:
                    mitig_list = _json.loads(mitig_list)
                except Exception:
                    mitig_list = [mitig_list]
            for m in mitig_list:
                click.echo(f"      → {m}")

    click.echo()
    click.secho(f"  {len(threats)} threat(s) total.", fg="white")
    click.echo()


# ---------------------------------------------------------------------------
# export command
# ---------------------------------------------------------------------------

_FORMAT_EXTENSIONS = {
    "simple": ".json",
    "full": ".json",
    "sarif": ".sarif",
    "markdown": ".md",
    "pdf": ".pdf",
}


@models.command(name="export")
@click.argument("model_id")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["simple", "full", "sarif", "markdown", "pdf"], case_sensitive=False),
    required=True,
    help="Export format: simple/full (JSON), sarif (GitHub Security), markdown, or pdf",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default=None,
    help="Output file path (default: {id_prefix}_{format}{ext} in current directory)",
)
@click.option(
    "--source-file",
    "source_file",
    default=None,
    help=(
        "SARIF only: repo-relative path GitHub code scanning should anchor "
        "non-dependency results to — point this at your description file in "
        "the repo. Defaults to 'threat-model.md' when not given."
    ),
)
@click.option(
    "--manifest-path",
    "manifest_path",
    default=None,
    help=(
        "SARIF only: repo-relative path of the package.json that dependency "
        "findings anchor to (as `run --manifest` sets it). Defaults to 'package.json'."
    ),
)
def export_model(
    model_id: str,
    output_format: str,
    output: Path | None,
    source_file: str | None,
    manifest_path: str | None,
) -> None:
    """Export a saved threat model to a file.

    MODEL_ID can be a full UUID or a unique prefix (e.g. 'a1b2c3d4').

    Examples:

        \b
        paranoid models export a1b2c3d4 --format markdown -o report.md
        paranoid models export a1b2c3d4 --format pdf -o report.pdf
        paranoid models export a1b2c3d4 --format sarif -o findings.sarif --source-file docs/threat-model.md
        paranoid models export a1b2c3d4 --format sarif --manifest-path web/package.json
        paranoid models export a1b2c3d4 --format simple -o threats.json
        paranoid models export a1b2c3d4 --format full
    """
    try:
        run_async(
            _export_model_async(
                model_id=model_id,
                output_format=output_format,
                output=output,
                source_file=source_file,
                manifest_path=manifest_path,
            )
        )
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _export_model_async(
    model_id: str,
    output_format: str,
    output: Path | None,
    source_file: str | None = None,
    manifest_path: str | None = None,
) -> None:
    from backend.db import crud
    from backend.export.sarif import sanitize_source_file

    for flag, value in (("--source-file", source_file), ("--manifest-path", manifest_path)):
        if value is not None and sanitize_source_file(value) is None:
            raise CLIError(
                f"Invalid {flag}: must be a relative path with no '..' segment, "
                "URL scheme, or leading '/', and no longer than 1024 characters"
            )

    # Resolve full UUID or prefix
    if len(model_id) == 36:
        model = await crud.get_threat_model(model_id)
    else:
        try:
            model = await crud.find_threat_model_by_prefix(model_id)
        except ValueError as e:
            raise CLIError(str(e)) from e

    if model is None:
        raise CLIError(
            f"No threat model found matching '{model_id}'.\n"
            "Run 'paranoid models list' to see available models."
        )

    threats = await crud.list_threats(model["id"])

    # Determine output path
    ext = _FORMAT_EXTENSIONS[output_format]
    if output is None:
        output_path = Path(f"{model['id'][:8]}_{output_format}{ext}")
    elif not output.suffix:
        output_path = output.with_suffix(ext)
    else:
        output_path = output
    # As `run -o` does (BB-119): `-o out/new/dir/f.sarif` failed on the missing dirs.
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Markdown and PDF load their inputs exactly as GET /export does (B1): the
    # report used to leave out the context, enrichment, dependencies and diagrams.
    if output_format == "markdown":
        from backend.export.markdown import export_markdown
        from backend.export.report_inputs import gather_report_inputs

        md = export_markdown(**await gather_report_inputs(model))
        output_path.write_text(md, encoding="utf-8")

    elif output_format == "pdf":
        from backend.export.pdf import export_pdf
        from backend.export.report_inputs import gather_report_inputs

        output_path.write_bytes(export_pdf(**await gather_report_inputs(model)))

    elif output_format == "sarif":
        from backend.export.sarif import export_sarif, threat_from_row
        from backend.models.state import ThreatsList

        stride_rows = [r for r in threats if r.get("stride_category")]
        skipped = len(threats) - len(stride_rows)
        if skipped:
            click.secho(
                f"  ⚠ Skipping {skipped} MAESTRO threat(s) — SARIF export is STRIDE-only",
                fg="yellow",
            )

        built = []
        for r in stride_rows:
            try:
                built.append(threat_from_row(r))
            except Exception as exc:
                click.secho(f"  ⚠ Skipping threat '{r.get('name', '?')}': {exc}", fg="yellow")

        threats_list = ThreatsList.model_construct(threats=built)
        sarif_data = export_sarif(
            threats=threats_list,
            model_id=model["id"],
            framework=model.get("framework", "STRIDE"),
            source_file=source_file,
            **({"dependency_manifest_path": manifest_path} if manifest_path else {}),
        )
        output_path.write_text(json.dumps(sarif_data, indent=2), encoding="utf-8")

    elif output_format == "simple":
        simple = {
            "model_id": model["id"],
            "title": model.get("title"),
            "framework": model.get("framework"),
            "created_at": model.get("created_at"),
            "threats": [
                {
                    "name": t.get("name"),
                    "category": _category_from_row(t),
                    "target": t.get("target"),
                    "impact": t.get("impact"),
                    "likelihood": t.get("likelihood"),
                    "dread_score": t.get("dread_score"),
                    "mitigation_count": len(t.get("mitigations") or []),
                    "source": t.get("source") or "llm",
                    "confidence": t.get("confidence"),
                }
                for t in threats
            ],
        }
        output_path.write_text(json.dumps(simple, indent=2), encoding="utf-8")

    else:  # full
        output_path.write_text(
            json.dumps({"model": model, "threats": threats}, indent=2, default=str),
            encoding="utf-8",
        )

    click.echo()
    click.secho(
        f"  ✓ Exported {len(threats)} threat(s) → {output_path}",
        fg="green",
    )
    click.echo()


# ---------------------------------------------------------------------------
# review command
# ---------------------------------------------------------------------------


@models.command(name="review")
@click.argument("model_id")
@click.option(
    "--status",
    type=click.Choice([s.value for s in ThreatStatus], case_sensitive=False),
    required=True,
    help="Target status to apply to matching threats",
)
@click.option(
    "--source",
    "source_filter",
    type=click.Choice([o.value for o in ThreatOrigin], case_sensitive=False),
    default=None,
    help="Only update threats from this source (default: all sources)",
)
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    default=False,
    help="Skip confirmation prompt (for scripting/CI)",
)
def review_threats(model_id: str, status: str, source_filter: str | None, yes: bool) -> None:
    """Bulk-update threat status for a saved model.

    MODEL_ID can be a full UUID or a unique prefix (e.g. 'a1b2c3d4').

    Examples:

        \b
        paranoid models review a1b2c3d4 --status approved
        paranoid models review a1b2c3d4 --status approved --source rule_engine --yes
        paranoid models review a1b2c3d4 --status rejected --yes
    """
    try:
        run_async(
            _review_threats_async(
                model_id=model_id,
                status=status,
                source_filter=source_filter,
                yes=yes,
            )
        )
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _review_threats_async(
    model_id: str, status: str, source_filter: str | None, yes: bool
) -> None:
    from backend.db import crud

    if len(model_id) == 36:
        model = await crud.get_threat_model(model_id)
    else:
        try:
            model = await crud.find_threat_model_by_prefix(model_id)
        except ValueError as e:
            raise CLIError(str(e)) from e

    if model is None:
        raise CLIError(
            f"No threat model found matching '{model_id}'.\n"
            "Run 'paranoid models list' to see available models."
        )

    threats = await crud.list_threats(model["id"])
    if source_filter:
        threats = [t for t in threats if (t.get("source") or "llm") == source_filter]

    if not threats:
        filter_note = f" with source='{source_filter}'" if source_filter else ""
        click.secho(f"  No threats found{filter_note}.", fg="yellow")
        return

    filter_note = f" (source: {source_filter})" if source_filter else ""
    click.echo()
    click.echo(
        f"  {len(threats)} threat(s){filter_note} will be set to "
        + click.style(status, bold=True)
        + f" in model {model['id'][:8]}…"
    )

    if not yes:
        # Like delete/prune: "n" is a choice, not an error (BB-120: abort=True
        # raised click.Abort, reported as "Unexpected error" with exit 1).
        confirmed = click.confirm("  Proceed?", default=False)
        if not confirmed:
            click.echo()
            click.secho("  Cancelled.", fg="yellow")
            click.echo()
            return

    threat_ids = [t["id"] for t in threats]
    updated = await crud.bulk_update_threat_status(threat_ids, status)
    click.echo()
    click.secho(f"  ✓ Updated {updated} threat(s) to {status}.", fg="green")
    click.echo()


# ---------------------------------------------------------------------------
# delete command
# ---------------------------------------------------------------------------


@models.command(name="delete")
@click.argument("model_id")
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    default=False,
    help="Skip confirmation prompt (for scripting/CI)",
)
def delete_model(model_id: str, yes: bool) -> None:
    """Delete a saved threat model and all its threats.

    MODEL_ID can be a full UUID or a unique prefix (e.g. 'a1b2c3d4').
    All threats, assets, flows, and pipeline run records are deleted via CASCADE.

    Examples:

        \b
        paranoid models delete a1b2c3d4
        paranoid models delete a1b2c3d4 --yes
    """
    try:
        run_async(_delete_model_async(model_id=model_id, yes=yes))
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _delete_model_async(model_id: str, yes: bool) -> None:
    from backend.db import crud

    # Resolve full UUID or prefix
    if len(model_id) == 36:
        model = await crud.get_threat_model(model_id)
    else:
        try:
            model = await crud.find_threat_model_by_prefix(model_id)
        except ValueError as e:
            raise CLIError(str(e)) from e

    if model is None:
        raise CLIError(
            f"No threat model found matching '{model_id}'.\n"
            "Run 'paranoid models list' to see available models."
        )

    threats = await crud.list_threats(model["id"])
    title = model.get("title") or "untitled"
    short_id = model["id"][:8]

    click.echo()
    click.secho(f"  Model:    {title}", bold=True)
    click.echo(f"  ID:       {short_id}")
    click.echo(f"  Created:  {_format_date(model.get('created_at', ''))}")
    click.echo(f"  Threats:  {len(threats)}")
    click.echo()

    if not yes:
        confirmed = click.confirm(
            click.style("  Delete this model and all its data?", fg="red"),
            default=False,
        )
        if not confirmed:
            click.echo()
            click.secho("  Cancelled.", fg="yellow")
            click.echo()
            return

    if not await crud.delete_threat_model(model["id"]):
        click.echo()
        click.secho(f"  ✗ Model {short_id} has a run in progress; wait for it to finish.", fg="red")
        click.echo()
        raise SystemExit(1)

    click.echo()
    click.secho(f"  ✓ Deleted model {short_id} ({len(threats)} threat(s) removed).", fg="green")
    click.echo()


# ---------------------------------------------------------------------------
# prune command
# ---------------------------------------------------------------------------


@models.command(name="prune")
@click.option(
    "--older-than",
    "older_than_days",
    type=click.IntRange(1),
    default=None,
    metavar="DAYS",
    help="Delete models created more than DAYS days ago",
)
@click.option(
    "--status",
    type=click.Choice([s.value for s in ModelStatus], case_sensitive=False),
    default=None,
    help="Delete only models with this status (a model with a run in progress is skipped)",
)
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    default=False,
    help="Skip confirmation prompt",
)
def prune_models(older_than_days: int | None, status: str | None, yes: bool) -> None:
    """Bulk-delete saved threat models matching filter criteria.

    At least one filter (--older-than or --status) must be provided.
    All matching models and their associated data are permanently deleted.

    Examples:

        \b
        # Delete all models older than 30 days
        paranoid models prune --older-than 30

        \b
        # Delete all failed models without prompting
        paranoid models prune --status failed --yes

        \b
        # Delete failed models older than 7 days
        paranoid models prune --older-than 7 --status failed
    """
    if older_than_days is None and status is None:
        raise click.UsageError("Provide at least one filter: --older-than DAYS or --status STATUS")

    try:
        run_async(_prune_models_async(older_than_days=older_than_days, status=status, yes=yes))
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _prune_models_async(
    older_than_days: int | None,
    status: str | None,
    yes: bool,
) -> None:
    from backend.db import crud, crud_live_runs

    candidates = await crud.find_threat_models_for_prune(
        older_than_days=older_than_days,
        status=status,
    )

    if not candidates:
        click.echo()
        click.secho("  No models match the given criteria.", fg="yellow")
        click.echo()
        return

    # A run in progress (on the server, whose live_runs rows share this DB)
    # keeps its model: the DELETE itself skips it, so say so up front. An
    # 'in_progress' model with no running row is a crashed run's leftover.
    running = {
        m["id"]
        for m in candidates
        if await crud_live_runs.get_active_run("model", m["id"]) is not None
    }

    click.echo()
    click.secho(f"  {len(candidates) - len(running)} model(s) will be deleted:", bold=True)
    click.echo()
    for m in candidates:
        note = "  (run in progress, skipped)" if m["id"] in running else ""
        click.echo(
            f"    {m['id'][:8]}  {_format_date(m.get('created_at', ''))}  "
            f"[{m.get('status', '?')}]  {m.get('title', 'untitled')}{note}"
        )
    click.echo()
    if len(running) == len(candidates):
        click.secho("  Every matching model has a run in progress; nothing to delete.", fg="yellow")
        click.echo()
        return

    if not yes:
        confirmed = click.confirm(
            click.style(
                f"  Permanently delete {len(candidates) - len(running)} model(s) and all their data?",
                fg="red",
            ),
            default=False,
        )
        if not confirmed:
            click.echo()
            click.secho("  Cancelled.", fg="yellow")
            click.echo()
            return

    # Only what the preview listed; the DELETE still skips a run started since.
    deleted = await crud.delete_threat_models_batch(
        [m["id"] for m in candidates if m["id"] not in running]
    )

    click.echo()
    click.secho(f"  ✓ Deleted {deleted} model(s).", fg="green")
    if deleted < len(candidates):
        click.secho(f"  {len(candidates) - deleted} skipped: a run is in progress.", fg="yellow")
    click.echo()


# Defined in their own module (this one is long already); registered on the group here.
models.add_command(list_versions)
models.add_command(diff_versions)
