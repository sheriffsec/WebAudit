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
