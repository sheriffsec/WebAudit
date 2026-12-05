"""Command-line interface for VibeAudit."""

from __future__ import annotations

import typer

from vibeaudit.masking import install_masking_filter
from vibeaudit.pipeline import ScanError, scan_target
from vibeaudit.report import render_report
from vibeaudit.runner import TOOL_ALLOWLIST
from vibeaudit.scope import ScopeError, load_scope
from vibeaudit.storage import Storage
from vibeaudit.tools.whatweb import WhatWeb


install_masking_filter()
app = typer.Typer(no_args_is_help=True, add_completion=False, help="Local-first website security checks.")
scope_app = typer.Typer(no_args_is_help=True, add_completion=False, help="View the target allow-list.")
app.add_typer(scope_app, name="scope")


@app.command()
def doctor() -> None:
    """Show which checks can run on this computer."""
    typer.echo("VibeAudit local readiness")
    typer.echo("python-checks: available at Level 1")
    whatweb = WhatWeb()
    typer.echo(f"whatweb: {'available at Level 1' if whatweb.is_available() else 'unavailable (not installed)'}")
    for name in sorted(TOOL_ALLOWLIST):
        if name == "whatweb":
            continue
        typer.echo(f"{name}: not enabled in the current phase")


@scope_app.command("list")
def scope_list() -> None:
    """List configured targets without making a network request."""
    try:
        targets = load_scope()
    except ScopeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    for target in targets.values():
        typer.echo(
            f"{target.name}\t{target.url}\t{target.target_type}\tmax_level={target.max_level}\tallow_deep={target.allow_deep}"
        )


@app.command()
def scan(
    target: str = typer.Option(..., "--target", help="A target name from config/scope.yaml."),
    level: int = typer.Option(1, "--level", min=1, max=3, help="Scan depth: 1, 2, or 3."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Use the local fallback text only."),
) -> None:
    """Run the implemented read-only checks on one configured target."""
    del no_ai  # AI is not enabled until Phase 4; Phase 1 always uses no-AI output.
    try:
        configured = load_scope()
        if target not in configured:
            raise ScopeError(f"Unknown target {target!r}; only targets in scope.yaml can be scanned.")
        selected = configured[target]
        typed_confirmation = ""
        deep_confirmation = ""
        if selected.target_type == "owned":
            typed_confirmation = typer.prompt(f"Type {selected.hostname} to confirm you own or may test this site")
        if level == 3:
            deep_confirmation = typer.prompt(f"Level 3 can change site behavior. Type {selected.hostname} again to confirm")
        run = scan_target(
            target,
            level,
            typed_target_confirmation=typed_confirmation,
            deep_confirmation=deep_confirmation,
        )
    except (ScopeError, ScanError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"Scan {run.id}: {run.status}")
    typer.echo(f"Findings: {len(run.findings)}")
    typer.echo(f"Report: data/runs/{run.id}/report.html")
    for tool in run.tools:
        suffix = f" — {tool.reason}" if tool.reason else ""
        typer.echo(f"{tool.name}: {tool.status}{suffix}")


@app.command()
def report(run_id: str = typer.Argument(..., help="ID of a scan already stored by VibeAudit.")) -> None:
    """Render an HTML report for a saved scan."""
    run = Storage().get_run(run_id)
    if run is None:
        typer.echo("No saved scan has that ID.", err=True)
        raise typer.Exit(code=2)
    path = render_report(run)
    typer.echo(str(path))


@app.command()
def serve() -> None:
    """Run the local web application on 127.0.0.1:8000."""
    import uvicorn

    from vibeaudit.web.app import create_app

    uvicorn.run(create_app(), host="127.0.0.1", port=8000, log_level="info")


if __name__ == "__main__":
    app()
