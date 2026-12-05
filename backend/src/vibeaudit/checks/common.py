"""Finding construction shared by the built-in checks."""

from __future__ import annotations

from urllib.parse import urljoin

from vibeaudit.masking import mask_text
from vibeaudit.models import Finding
from vibeaudit.scope import ScopeTarget


CWE_BY_TYPE: dict[str, int] = {
    "missing_csp": 693,
    "missing_x_content_type_options": 693,
    "missing_referrer_policy": 693,
    "missing_permissions_policy": 693,
    "missing_frame_protection": 1021,
    "missing_hsts": 319,
    "cookie_missing_secure": 614,
    "cookie_missing_httponly": 1004,
    "cookie_missing_samesite": 1275,
    "exposed_env_file": 538,
    "exposed_git_folder": 527,
    "hardcoded_secret_in_js": 798,
    "tech_version_disclosure": 200,
    "external_script_no_sri": 829,
    "verbose_error_page": 209,
}

ATTACK_BY_TYPE: dict[str, str] = {
    "exposed_env_file": "T1552.001",
    "hardcoded_secret_in_js": "T1552.001",
    "exposed_git_folder": "T1213.003",
    "known_app_vulnerability": "T1190",
    "open_remote_access_port": "T1133",
    "default_credentials": "T1078.001",
    "tech_version_disclosure": "T1592.002",
}


def make_finding(
    *,
    run_id: str,
    target: ScopeTarget,
    path: str,
    finding_type: str,
    title: str,
    severity: str,
    evidence: str = "",
    tool: str = "python-checks",
    raw_ref: str | None = None,
) -> Finding:
    return Finding(
        run_id=run_id,
        tools=[tool],
        finding_type=finding_type,
        title=title,
        severity=severity,  # type: ignore[arg-type]
        url=urljoin(target.url.rstrip("/") + "/", path.lstrip("/")),
        evidence_masked=mask_text(evidence)[:1000],
        cwe=CWE_BY_TYPE.get(finding_type),
        attack_techniques=[ATTACK_BY_TYPE[finding_type]] if finding_type in ATTACK_BY_TYPE else [],
        level=1,
        raw_ref=raw_ref,
    )
