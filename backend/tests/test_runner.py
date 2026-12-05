from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from vibeaudit.runner import TOOL_ALLOWLIST, ToolRunError, run_tool


def test_runner_refuses_a_tool_outside_allowlist():
    with pytest.raises(ToolRunError, match="not allow-listed"):
        run_tool("unknown", [], timeout_seconds=1, max_output_bytes=100)


def test_runner_uses_argument_list_and_caps_output(monkeypatch):
    monkeypatch.setitem(TOOL_ALLOWLIST, "whatweb", sys.executable)
    result = run_tool(
        "whatweb",
        ["-c", "import sys; print(sys.argv[1])", "; touch this-is-not-a-shell"],
        timeout_seconds=2,
        max_output_bytes=64,
    )
    assert result.returncode == 0
    assert b"; touch this-is-not-a-shell" in result.stdout
    assert result.truncated is False


def test_runner_truncates_large_output_and_times_out(monkeypatch):
    monkeypatch.setitem(TOOL_ALLOWLIST, "whatweb", sys.executable)
    large = run_tool("whatweb", ["-c", "print('x' * 2000)"], timeout_seconds=2, max_output_bytes=100)
    assert large.truncated
    assert len(large.stdout) <= 100
    slow = run_tool("whatweb", ["-c", "import time; time.sleep(5)"], timeout_seconds=0.1, max_output_bytes=100)
    assert slow.timed_out


def test_runner_kills_the_whole_process_group(monkeypatch, tmp_path: Path):
    monkeypatch.setitem(TOOL_ALLOWLIST, "whatweb", sys.executable)
    marker = tmp_path / "child-alive.txt"
    child_code = f"import time; time.sleep(1); open({str(marker)!r}, 'w').write('alive')"
    parent_code = (
        "import subprocess,sys,time; "
        f"subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
        "time.sleep(10)"
    )
    result = run_tool("whatweb", ["-c", parent_code], timeout_seconds=0.2, max_output_bytes=100)
    assert result.timed_out
    time.sleep(1.1)
    assert not marker.exists()
