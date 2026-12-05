"""Self-contained, autoescaped HTML report rendering."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from vibeaudit.masking import mask_model
from vibeaudit.models import ScanRun
from vibeaudit.scope import PROJECT_ROOT


TEMPLATE_DIR = Path(__file__).resolve().parent / "web" / "templates"


def render_report(run: ScanRun, output_path: Path | None = None) -> Path:
    run = mask_model(run)
    destination = output_path or PROJECT_ROOT / "data" / "runs" / run.id / "report.html"
    destination.parent.mkdir(parents=True, exist_ok=True)
    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template("report.html.j2")
    destination.write_text(template.render(run=run), encoding="utf-8")
    return destination


def render_text_report(run: ScanRun) -> str:
    run = mask_model(run)

    def text(value: object, fallback: str = "Not available") -> str:
        normalized = " ".join(str(value or "").split())
        return normalized or fallback

    gemini_count = sum(
        explanation.get("source") == "Gemini"
        for explanation in run.ai_explanations.values()
    )
    if gemini_count:
        ai_note = (
            f"Gemini AI generated {gemini_count} of {len(run.findings)} finding explanations. "
            "Scan evidence and severity come from VibeAudit checks."
        )
    else:
        ai_note = "Gemini AI did not generate explanations for this report; it uses VibeAudit scan results and built-in guidance."

    lines = [
        "VibeAudit scan report",
        "=" * 22,
        f"Target: {text(run.target_name)}",
        f"URL: {text(run.target_url)}",
        f"Status: {text(run.status)}",
        f"Scan level: {run.level}",
        f"Started: {run.started_at.isoformat()}",
        f"Finished: {run.finished_at.isoformat() if run.finished_at else 'Not finished'}",
        f"AI assistance: {ai_note}",
        "",
        "Summary",
        "-------",
        text(run.summary, "No summary is available."),
        "",
        "Scan stages",
        "-----------",
    ]
    for tool in run.tools:
        detail = f" — {text(tool.reason)}" if tool.reason else ""
        lines.append(f"{text(tool.name)}: {text(tool.status)}{detail}")

    lines.extend(["", "Findings", "--------"])
    if not run.findings:
        lines.append("No findings were recorded by the checks that ran.")
    for index, finding in enumerate(run.findings, start=1):
        explanation = run.ai_explanations.get(finding.id, {})
        title = text(explanation.get("headline") or finding.title)
        lines.extend([
            "",
            f"{index}. [{finding.severity.upper()}] {title}",
            f"Type: {text(finding.finding_type)}",
            f"URL: {text(finding.url)}",
            f"Tools: {text(', '.join(finding.tools))}",
            f"Evidence: {text(finding.evidence_masked)}",
        ])
        for key, label in (
            ("what_is_wrong", "What was found"),
            ("why_it_matters", "Why it matters"),
            ("source", "Explanation source"),
        ):
            if explanation.get(key):
                lines.append(f"{label}: {text(explanation[key])}")
        fix_steps = explanation.get("fix_steps")
        if isinstance(fix_steps, list) and fix_steps:
            lines.append("Suggested steps:")
            lines.extend(f"- {text(step)}" for step in fix_steps)

    services = [item for item in run.observations if item.get("kind") == "service"]
    if services:
        lines.extend(["", "Open ports and services", "-----------------------"])
        for service in services:
            port = f"{text(service.get('port'))}/{text(service.get('protocol'))}"
            name = text(service.get("product") or service.get("service"), "Unknown service")
            version = text(service.get("version"), "")
            lines.append(f"{port}: {name}{f' {version}' if version else ''}")

    lines.extend([
        "",
        "Scope note",
        "----------",
        "A clean report does not prove a site is safe. Scan only websites you own or have permission to test.",
    ])
    return "\n".join(lines) + "\n"
