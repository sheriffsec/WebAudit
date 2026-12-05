from __future__ import annotations

from pathlib import Path

from vibeaudit.pipeline import _add_tool_results, _gemini_skip_reason, scan_target
from vibeaudit.report import render_report, render_text_report
from vibeaudit.scope import ScopeError
from vibeaudit.storage import Storage


def test_gemini_skip_reason_names_missing_configuration():
    reason = _gemini_skip_reason(
        {"AI_PROVIDER": "gemini", "AI_MODEL": "gemini-model", "AI_API_KEY": ""},
        enabled=True,
        stopped=False,
    )
    assert "AI_API_KEY" in reason
    assert ".env" in reason


def test_gemini_skip_reason_distinguishes_disabled_from_unconfigured():
    reason = _gemini_skip_reason(
        {"AI_PROVIDER": "gemini", "AI_MODEL": "gemini-model", "AI_API_KEY": "configured"},
        enabled=False,
        stopped=False,
    )
    assert "turned off" in reason
    assert "not configured" not in reason


def test_open_ssh_port_is_informational_not_a_vulnerability():
    from vibeaudit.ai.explainer import explain_finding
    from vibeaudit.models import Finding, ScanRun

    run = ScanRun(target_name="fixture-lab", target_url="https://example.test", level=1)
    _add_tool_results(
        run,
        "nmap",
        [{"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH"}],
    )

    finding = next(item for item in run.findings if item.finding_type == "open_remote_access_port")
    assert finding.severity == "info"
    assert "22/tcp is open" in finding.title
    explanation = explain_finding(finding, run)
    assert explanation["source"] == "Built-in fallback"
    assert "does not prove a vulnerability" in explanation["why_it_matters"]

    legacy = Finding(
        run_id=run.id,
        finding_type="open_remote_access_port",
        title="Remote-access port 22/tcp is open.",
        severity="critical",
        url=run.target_url,
        level=1,
    )
    run.findings = [legacy]
    run.summary = "The scan recorded 1 findings. 1 are high or critical."
    normalized = ScanRun.model_validate_json(run.model_dump_json())
    assert normalized.findings[0].severity == "info"
    assert "0 are high or critical" in normalized.summary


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


def test_text_report_includes_gemini_attribution_and_masked_evidence():
    from vibeaudit.models import Finding, ScanRun

    run = ScanRun(
        target_name="lab",
        target_url="https://example.test",
        level=1,
        status="completed",
    )
    finding = Finding(
        run_id=run.id,
        finding_type="example",
        tools=["fixture"],
        title="Example finding",
        severity="info",
        url="https://example.test/",
        evidence_masked="token=sk-123456789012345678901234",
        level=1,
    )
    run.findings.append(finding)
    run.ai_explanations[finding.id] = {
        "headline": "Example explanation",
        "source": "Gemini",
        "what_is_wrong": "An example issue.",
    }

    rendered = render_text_report(run)
    assert "Gemini AI generated explanations for 1 of 1 findings" in rendered
    assert "Example explanation" in rendered
    assert "Location: https://example.test/ | Check: fixture" in rendered
    assert "Type:" not in rendered
    assert "sk-123456789012345678901234" not in rendered
