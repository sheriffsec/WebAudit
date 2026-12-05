from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from vibeaudit.scope import ScopeError, authorize_scan, get_target, load_scope, validate_target_url


def test_default_scope_contains_only_local_demo():
    targets = load_scope()
    assert list(targets) == ["local-nginx-metrics-demo"]
    assert targets["local-nginx-metrics-demo"].url == "http://127.0.0.1:3000"
    assert targets["local-nginx-metrics-demo"].is_loopback


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "http://192.168.1.0/24",
        "http://127.0.0.1,127.0.0.2",
        "http://127.0.0.1/*",
        "http://user:pass@127.0.0.1:3000",
        "http://127.0.0.1:99999",
    ],
)
def test_invalid_lab_targets_are_rejected(url: str):
    with pytest.raises(ScopeError):
        validate_target_url(url, "lab")


def test_unknown_target_is_refused(tmp_path: Path):
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text("targets: []\n", encoding="utf-8")
    with pytest.raises(ScopeError, match="Unknown target"):
        get_target("not-listed", scope_path)


def test_owned_target_requires_domain_confirmation_and_development_loopback(tmp_path: Path):
    path = tmp_path / "scope.yaml"
    path.write_text(
        yaml.safe_dump(
            {"targets": [{"name": "owned-local", "url": "http://localhost:8080", "type": "owned", "max_level": 2, "allow_deep": False}]}
        ),
        encoding="utf-8",
    )
    target = load_scope(path)["owned-local"]
    with pytest.raises(ScopeError, match="Type the target"):
        authorize_scan(target, 1)
    authorize_scan(target, 1, typed_target_confirmation="localhost")


def test_level_three_requires_deep_flag_and_second_confirmation(local_scope_files):
    scope_path, _settings_path, _url = local_scope_files
    target = load_scope(scope_path)["fixture-lab"]
    with pytest.raises(ScopeError, match="second typed confirmation"):
        authorize_scan(target, 3)
    authorize_scan(target, 3, deep_confirmation=target.hostname)


def test_public_owned_target_is_blocked_during_development(tmp_path: Path):
    path = tmp_path / "scope.yaml"
    path.write_text(
        yaml.safe_dump(
            {"targets": [{"name": "owned", "url": "https://example.com", "type": "owned", "max_level": 1, "allow_deep": False}]}
        ),
        encoding="utf-8",
    )
    target = load_scope(path)["owned"]
    with pytest.raises(ScopeError, match="Development scans are restricted"):
        authorize_scan(target, 1, typed_target_confirmation="example.com")
