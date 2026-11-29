"""`paranoid models versions` and `paranoid models diff` — a model's saved versions."""

import json
from typing import TYPE_CHECKING, Any

import click

from cli.async_runner import run_async
from cli.errors import CLIError


if TYPE_CHECKING:
    from backend.models.extended import ModelSnapshot


_CURRENT = "current"


def _run(coro: Any) -> None:
    try:
        run_async(coro)
    except CLIError as e:
        click.secho(f"\n✗ Error: {e.message}", fg="red", err=True)
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.secho(f"\n✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


async def _resolve_model(model_id: str) -> dict[str, Any]:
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
    return model


@click.command(name="versions")
@click.argument("model_id")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output as JSON")
def list_versions(model_id: str, as_json: bool) -> None:
    """List a model's saved versions, newest first.

    Every completed run, context extraction and CLI run saves one. MODEL_ID
    can be a full UUID or a unique prefix.

    Examples:

        \b
        paranoid models versions a1b2c3d4
        paranoid models versions a1b2c3d4 --json
    """
    _run(_list_versions_async(model_id, as_json))


async def _list_versions_async(model_id: str, as_json: bool) -> None:
    from backend.db import versions

    model = await _resolve_model(model_id)
    rows = await versions.list_versions(model["id"])

    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return

    click.echo()
    if not rows:
        click.secho(f"  No versions saved for {model.get('title') or model['id']}.", fg="yellow")
        click.echo()
        return
    click.secho(f"  {'Version':>7}  {'Kind':<9}  {'Threats':>7}  Created", fg="cyan", bold=True)
    click.secho("  " + "-" * 48, fg="white")
    for row in rows:
        created = (row.get("created_at") or "")[:16].replace("T", " ")
        click.echo(
            f"  {'v' + str(row['number']):>7}  {row['kind']:<9}  {row['threat_count']:>7}  {created}"
        )
    click.echo()
    click.secho(
        f"  Compare two with 'paranoid models diff {model['id'][:8]} --from N --to M'.",
        fg="white",
    )
    click.echo()


def _parse_to(value: str) -> int | None:
    if value == _CURRENT:
        return None
    try:
        number = int(value.removeprefix("v"))
    except ValueError:
        raise click.BadParameter("must be a version number or 'current'") from None
    if number < 1:
        raise click.BadParameter("must be 1 or more")
    return number


@click.command(name="diff")
@click.argument("model_id")
@click.option(
    "--from", "from_version", type=click.IntRange(min=1), required=True, help="Base version"
)
@click.option(
    "--to",
    "to_version",
    default=_CURRENT,
    show_default=True,
    help="Head version: a number, or 'current' for the model as it is now",
)
@click.option(
    "--threshold",
    type=click.FloatRange(0.0, 1.0),
    default=0.75,
    show_default=True,
    help="Similarity needed to treat two threats as the same one",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Output as JSON")
def diff_versions(
    model_id: str, from_version: int, to_version: str, threshold: float, as_json: bool
) -> None:
    """Show what changed between two versions of a model.

    Threats are added, removed or changed; assets, flows and trust boundaries
    are added, removed, renamed or changed.

    Examples:

        \b
        paranoid models diff a1b2c3d4 --from 1 --to 2
        paranoid models diff a1b2c3d4 --from 3            # v3 vs the current model
        paranoid models diff a1b2c3d4 --from 1 --to 2 --json
    """
    _run(_diff_versions_async(model_id, from_version, _parse_to(to_version), threshold, as_json))


async def _snapshot(model_id: str, number: int) -> "ModelSnapshot":
    from backend.db import versions

    row = await versions.get_version(model_id, number)
    if row is None:
        raise CLIError(
            f"The model has no version {number}. Run 'paranoid models versions' to list them."
        )
    return row["snapshot"]


async def _diff_versions_async(
    model_id: str, base: int, head: int | None, threshold: float, as_json: bool
) -> None:
    from backend.db import versions
    from backend.db.crud_diff import compare_snapshots

    model = await _resolve_model(model_id)
    base_snapshot = await _snapshot(model["id"], base)
    head_snapshot = (
        await versions.current_snapshot(model["id"])
        if head is None
        else await _snapshot(model["id"], head)
    )
    diff = compare_snapshots(base_snapshot, head_snapshot, threshold)
    head_label = _CURRENT if head is None else head

    if as_json:
        click.echo(
            json.dumps(
                {"model_id": model["id"], "base_version": base, "head_version": head_label, **diff},
                indent=2,
                default=str,
            )
        )
        return
    _print_diff(model, base, head_label, diff)


def _threat_label(threat: dict[str, Any] | None) -> str:
    threat = threat or {}
    category = threat.get("stride_category") or threat.get("maestro_category") or "—"
    return f"{threat.get('name', 'unnamed')}  ({category})"


def _context_label(kind: str, row: dict[str, Any]) -> str:
    if kind == "assets":
        return row.get("name") or ""
    return f"{row.get('source_entity', '')} → {row.get('target_entity', '')}"


def _print_diff(model: dict[str, Any], base: int, head: int | str, diff: dict[str, Any]) -> None:
    summary = diff["summary"]
    head_text = "current" if head == _CURRENT else f"v{head}"
    click.echo()
    click.secho(
        f"  {model.get('title') or model['id']}: v{base} → {head_text}", fg="cyan", bold=True
    )
    click.secho("  " + "=" * 60, fg="white")
    click.echo(
        f"  Threats: {summary['base_count']} → {summary['head_count']}   "
        + click.style(f"+{summary['added']}", fg="green")
        + "  "
        + click.style(f"-{summary['removed']}", fg="red")
        + "  "
        + click.style(f"~{summary['changed']}", fg="yellow")
        + f"  ={summary['unchanged']}"
    )

    markers = {"added": ("+", "green"), "removed": ("-", "red"), "changed": ("~", "yellow")}
    for entry in diff["threats"]:
        marker = markers.get(entry["status"])
        if marker is None:
            continue
        threat = entry["head"] if entry["status"] != "removed" else entry["base"]
        click.secho(f"    {marker[0]} {_threat_label(threat)}", fg=marker[1])

    for kind, title in (
        ("assets", "Assets"),
        ("flows", "Data flows"),
        ("trust_boundaries", "Trust boundaries"),
    ):
        part = diff["context"][kind]
        if not (part["added"] or part["removed"] or part["renamed"] or part["changed"]):
            continue
        click.echo()
        click.secho(f"  {title}", fg="cyan")
        for row in part["added"]:
            click.secho(f"    + {_context_label(kind, row)}", fg="green")
        for row in part["removed"]:
            click.secho(f"    - {_context_label(kind, row)}", fg="red")
        for pair in part["renamed"]:
            click.secho(
                f"    ~ {_context_label(kind, pair['base'])} → renamed "
                f"{_context_label(kind, pair['head'])}",
                fg="yellow",
            )
        for pair in part["changed"]:
            click.secho(f"    ~ {_context_label(kind, pair['head'])} (changed)", fg="yellow")
    click.echo()
