from __future__ import annotations

from pathlib import Path

import pytest

from tests.fixtures.weak_server import in_memory


@pytest.fixture
def weak_server():
    yield in_memory()


@pytest.fixture
def local_scope_files(tmp_path: Path, weak_server):
    import yaml

    base_url, _server, _transport = weak_server
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text(
        yaml.safe_dump(
            {
                "targets": [
                    {
                        "name": "fixture-lab",
                        "url": base_url,
                        "type": "lab",
                        "max_level": 3,
                        "allow_deep": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    settings_path = tmp_path / "settings.yaml"
    settings_path.write_text(
        yaml.safe_dump(
            {
                "defaults": {
                    "request_timeout_seconds": 2,
                    "tool_timeout_seconds": 12,
                    "max_output_bytes": 65536,
                    "requests_per_second": 1000,
                },
                "levels": {1: ["python-checks", "whatweb"]},
            }
        ),
        encoding="utf-8",
    )
    return scope_path, settings_path, base_url
