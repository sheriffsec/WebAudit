from __future__ import annotations

import json
import logging
from pathlib import Path

from vibeaudit.audit_log import write_scan_event
from vibeaudit.masking import SecretMaskingFilter, mask_secret, mask_text
from vibeaudit.models import Finding, ScanRun
from vibeaudit.storage import Storage


def test_mask_secret_keeps_only_first_and_last_four_characters():
    assert mask_secret("1234567890abcdef") == "1234********cdef"
    assert mask_secret("short") == "*****"


def test_mask_text_masks_common_key_patterns():
    secret = "AKIA1234567890ABCDEF"
    assert secret not in mask_text(f"key={secret}")


def test_logging_filter_masks_message_and_format_arguments():
    record = logging.LogRecord("test", logging.INFO, "test.py", 1, "token=%s", ("sk-123456789012345678901234",), None)
    SecretMaskingFilter().filter(record)
    assert "sk-123456789012345678901234" not in record.getMessage()


def test_audit_log_records_only_masked_metadata(tmp_path: Path):
    path = tmp_path / "audit.jsonl"
    secret = "ghp_abcdefghijklmnopqrstuvwxyz012345"
    write_scan_event(target="http://127.0.0.1:3000", level=1, tools=[secret], confirmation="lab-preapproved", status="completed", path=path)
    event = json.loads(path.read_text(encoding="utf-8"))
    assert secret not in path.read_text(encoding="utf-8")
    assert event["level"] == 1
    assert event["confirmation"] == "lab-preapproved"


def test_storage_round_trips_only_masked_findings(tmp_path: Path):
    store = Storage(tmp_path / "scan.sqlite3")
    run = ScanRun(target_name="fixture-lab", target_url="http://127.0.0.1:1234", level=1, status="completed")
    secret = "AKIA1234567890ABCDEF"
    finding = Finding(
        run_id=run.id,
        tools=["python-checks"],
        finding_type="hardcoded_secret_in_js",
        title="Possible key",
        severity="high",
        url=run.target_url + "/app.js",
        evidence_masked=secret,
        cwe=798,
        attack_techniques=["T1552.001"],
        level=1,
    )
    run.findings.append(finding)
    store.save_run(run)
    loaded = store.get_run(run.id)
    assert loaded is not None
    assert secret not in loaded.findings[0].evidence_masked
    assert secret.encode() not in (tmp_path / "scan.sqlite3").read_bytes()


def test_ai_cache_masks_before_saving(tmp_path: Path):
    store = Storage(tmp_path / "cache.sqlite3")
    secret = "sk-123456789012345678901234"
    store.add_ai_cache("cache-key", {"headline": f"Token {secret}"}, "2026-12-05T00:00:00Z")
    cached = store.get_ai_cache("cache-key")
    assert cached is not None
    assert secret not in str(cached)
