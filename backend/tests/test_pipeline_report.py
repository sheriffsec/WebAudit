from __future__ import annotations

from pathlib import Path

from vibeaudit.pipeline import scan_target
from vibeaudit.report import render_report
from vibeaudit.scope import ScopeError
from vibeaudit.storage import Storage


def test_level_one_end_to_end_creates_findings_report_and_masked_raw(local_scope_files, weak_server, tmp_path: Path, monkeypatch):
    from vibeaudit.tools.whatweb import WhatWeb

    scope_path, settings_path, _url = local_scope_files
    _base_url, _responder, transport = weak_server
    monkeypatch.setattr(WhatWeb, "is_available", lambda self: False)
    database_path = tmp_path / "data" / "vibeaudit.sqlite3"
    audit_path = tmp_path / "data" / "audit.jsonl"
    run = scan_target(
        "fixture-lab",
        1,
        scope_path=scope_path,
        settings_path=settings_path,
        database_path=database_path,
        audit_path=audit_path,
        http_transport=transport,
        ai_enabled=False,
    )
    assert run.status == "completed"
    assert {finding.finding_type for finding in run.findings} >= {
        "missing_csp",
        "exposed_env_file",
        "exposed_git_folder",
        "hardcoded_secret_in_js",
        "public_metrics_endpoint",
    }
    nginx_finding = next(finding for finding in run.findings if finding.finding_type == "tech_version_disclosure")
    assert "NGINX 1.18.0" in nginx_finding.title
    assert "1.30.8" in nginx_finding.evidence_masked
    assert any(item.get("kind") == "software_version" for item in run.observations)
    report_path = database_path.parent / "runs" / run.id / "report.html"
    assert report_path.is_file()
    assert "FAKE_API_KEY_DO_NOT_USE_123456789" not in report_path.read_text(encoding="utf-8")
    raw_files = list((report_path.parent / "raw").glob("*"))
    assert raw_files
    raw_text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in raw_files)
    assert "FAKE_API_KEY_DO_NOT_USE_123456789" not in raw_text
    assert "AKIAFAKEFAKEFAKE0000" not in raw_text
    assert "FAKE_API_KEY_DO_NOT_USE_123456789" not in database_path.read_bytes().decode("latin-1")
    assert "FAKE_API_KEY_DO_NOT_USE_123456789" not in audit_path.read_text(encoding="utf-8")
    assert Storage(database_path).get_run(run.id) is not None


def test_unknown_target_is_refused_before_any_request(tmp_path: Path):
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text("targets: []\n", encoding="utf-8")
    try:
        scan_target("outside-scope", 1, scope_path=scope_path, database_path=tmp_path / "db.sqlite", audit_path=tmp_path / "audit.jsonl")
    except ScopeError as exc:
        assert "Unknown target" in str(exc)
    else:
        raise AssertionError("Unknown target was accepted")


def test_levels_above_scope_max_are_refused(local_scope_files, tmp_path: Path):
    scope_path, settings_path, _url = local_scope_files
    import yaml

    scope_path.write_text(
        yaml.safe_dump({"targets": [{"name": "fixture-lab", "url": _url, "type": "lab", "max_level": 1, "allow_deep": False}]}),
        encoding="utf-8",
    )
    try:
        scan_target("fixture-lab", 2, scope_path=scope_path, settings_path=settings_path, database_path=tmp_path / "db.sqlite", audit_path=tmp_path / "audit.jsonl")
    except ScopeError as exc:
        assert "exceeds" in str(exc)
    else:
        raise AssertionError("A level above max_level was accepted")


def test_report_escapes_untrusted_finding_text(tmp_path: Path):
    from vibeaudit.models import Finding, ScanRun

    secret = "sk-123456789012345678901234"
    run = ScanRun(target_name="lab", target_url="http://127.0.0.1:3000", level=1, status="completed")
    run.findings.append(
        Finding(
            run_id=run.id,
            finding_type="example",
            tools=["fixture"],
            title="<script>alert('x')</script>",
            severity="info",
            url="http://127.0.0.1:3000/<img>",
            evidence_masked=f"<svg onload=alert(1)> token={secret}",
            level=1,
        )
    )
    rendered = render_report(run, tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<script>alert" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "<svg onload" not in rendered
    assert secret not in rendered
