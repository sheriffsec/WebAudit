from pathlib import Path

from vibeaudit.checks.http import HttpContext
from vibeaudit.checks.metrics import check_public_metrics
from vibeaudit.scope import ScopeTarget


def test_public_prometheus_metrics_is_reported_without_saving_body(weak_server):
    url, _responder, transport = weak_server
    target = ScopeTarget("fixture-lab", url, "lab", 3, True)
    context = HttpContext(target, timeout_seconds=2, requests_per_second=1000, transport=transport)
    try:
        findings = check_public_metrics(context, target, "fixture-run")
    finally:
        context.close()
    assert len(findings) == 1
    assert findings[0].finding_type == "public_metrics_endpoint"
    assert "/metrics" in findings[0].url
    assert "http_requests_total 47" not in findings[0].evidence_masked


def test_metrics_check_does_not_flag_a_single_page_app_fallback(weak_server):
    import httpx
    from tests.fixtures.weak_server import in_memory

    url, _responder, _transport = weak_server
    _url, _spa_responder, spa_transport = in_memory(port=3000, spa_fallback=True)
    target = ScopeTarget("fixture-lab", url, "lab", 3, True)
    context = HttpContext(target, timeout_seconds=2, requests_per_second=1000, transport=spa_transport)
    try:
        assert check_public_metrics(context, target, "fixture-run") == []
    finally:
        context.close()
