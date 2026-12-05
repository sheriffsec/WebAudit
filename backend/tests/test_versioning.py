from __future__ import annotations

import json

import httpx

from vibeaudit.ai.version_research import research_version
from vibeaudit.models import ScanRun
from vibeaudit.pipeline import _add_tool_results
from vibeaudit.versioning import assess_version


def test_open_source_version_baselines_are_cautious_and_dated():
    ssh = assess_version("OpenSSH", "OpenSSH_9.2p1 Debian-2+deb12u7")
    nginx = assess_version("nginx", "1.18.0")
    current_ssh = assess_version("OpenSSH", "10.6p2")

    assert ssh is not None and ssh["detected_version"] == "9.2p1"
    assert ssh["older_than_upstream"] is True
    assert ssh["latest_version"] == "10.6p2"
    assert ssh["checked_on"] == "2026-12-05"
    assert nginx is not None and nginx["older_than_upstream"] is True
    assert nginx["latest_version"] == "1.30.8"
    assert current_ssh is not None and current_ssh["older_than_upstream"] is False
    assert assess_version("Dropbear", "2022.83") is None


def test_nmap_openssh_version_is_added_as_an_info_finding():
    run = ScanRun(target_name="fixture", target_url="http://127.0.0.1:3000", level=2, status="running")
    _add_tool_results(run, "nmap", [{
        "port": 22,
        "protocol": "tcp",
        "service": "ssh",
        "product": "OpenSSH",
        "version": "9.2p1",
        "extra": "Debian",
    }])

    version_findings = [item for item in run.findings if item.finding_type == "tech_version_disclosure"]
    assert len(version_findings) == 1
    assert version_findings[0].severity == "info"
    assert version_findings[0].cwe == 200
    assert version_findings[0].attack_techniques == ["T1592.002 Gather Victim Host Information: Software"]
    service = next(item for item in run.observations if item.get("kind") == "service")
    assert "10.6p2" in str(service["version_status"])
    assert "backported fixes were not checked" in str(service["version_status"])


def test_gemini_grounded_version_research_uses_only_version_data_and_cited_sources():
    seen: dict[str, object] = {}

    def responder(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["key"] = request.headers.get("x-goog-api-key")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "steps": [{
                "type": "model_output",
                "content": [{
                    "type": "text",
                    "text": "A cited advisory reports a possible issue for this upstream line. A banner alone does not prove it is exploitable.",
                    "annotations": [
                        {"type": "url_citation", "title": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"},
                        {"type": "url_citation", "title": "Untrusted blog", "url": "https://attacker.example/exploit"},
                    ],
                }],
            }],
        })

    research = research_version(
        product="OpenSSH",
        detected_version="9.2p1",
        latest_version="10.6p2",
        release_track="Portable upstream",
        checked_on="2026-12-05",
        settings={"AI_MODEL": "gemini-test-model", "AI_API_KEY": "test-only-key"},
        transport=httpx.MockTransport(responder),
    )

    assert seen["url"] == "https://generativelanguage.googleapis.com/v1beta/interactions"
    assert seen["key"] == "test-only-key"
    assert "google_search" in str(seen["body"])
    assert "attacker.example" not in str(research)
    assert research["status"] == "grounded"
    assert len(research["sources"]) == 1
    assert research["sources"][0]["url"].startswith("https://nvd.nist.gov/")


def test_gemini_research_without_an_approved_citation_is_not_presented_as_a_match():
    def responder(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "steps": [{"type": "model_output", "content": [{"type": "text", "text": "Uncited result."}]}],
        })

    research = research_version(
        product="NGINX",
        detected_version="1.18.0",
        latest_version="1.30.8",
        release_track="Stable upstream",
        checked_on="2026-12-05",
        settings={"AI_MODEL": "gemini-test-model", "AI_API_KEY": "test-only-key"},
        transport=httpx.MockTransport(responder),
    )
    assert research["status"] == "unverified"
    assert research["sources"] == []
    assert "did not return" in str(research["summary"])
