from __future__ import annotations

from pathlib import Path

from vibeaudit.scope import ScopeTarget
from vibeaudit.tools.whatweb import WhatWeb


def test_whatweb_parser_reads_json_fixture():
    fixture = Path(__file__).parent / "fixtures" / "whatweb.json"
    records = WhatWeb().parse(fixture.read_bytes())
    assert len(records) == 1
    assert records[0]["target"] == "http://127.0.0.1:3000/"
    assert "HTTPServer" in records[0]["plugins"]


def test_whatweb_command_uses_safe_low_aggression_and_no_redirects(tmp_path: Path):
    target = ScopeTarget(name="lab", url="http://127.0.0.1:3000", target_type="lab", max_level=3, allow_deep=True)
    command = WhatWeb().build_command(target, tmp_path / "output.json", 8)
    assert "--aggression=1" in command
    assert "--follow-redirect=never" in command
    assert "--no-cookies" in command
    assert command[-1] == target.url
