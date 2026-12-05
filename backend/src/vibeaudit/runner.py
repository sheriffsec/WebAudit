"""Safe subprocess runner for fixed, allow-listed security tools."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path


TOOL_ALLOWLIST: dict[str, str] = {
    "whatweb": "whatweb",
    "testssl": "testssl",
    "gitleaks": "gitleaks",
    "subfinder": "subfinder",
    "nmap": "nmap",
    "nuclei": "nuclei",
    "nikto": "nikto",
    "zap-baseline.py": "zap-baseline.py",
    "zaproxy": "zaproxy",
    "ffuf": "ffuf",
}


@dataclass(frozen=True)
class ProcessResult:
    command: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    truncated: bool = False
    cancelled: bool = False


class ToolRunError(RuntimeError):
    """A tool could not be started or safely completed."""


def _read_bounded(stream, max_bytes: int, chunks: list[bytes], state: dict[str, int]) -> None:
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        remaining = max_bytes - state["size"]
        if remaining > 0:
            chunks.append(chunk[:remaining])
            state["size"] += min(len(chunk), remaining)
        if len(chunk) > remaining:
            state["truncated"] = 1


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=1)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def run_tool(
    tool_name: str,
    args: list[str],
    *,
    timeout_seconds: float,
    max_output_bytes: int,
    cwd: Path | None = None,
    cancel_event: threading.Event | None = None,
) -> ProcessResult:
    """Run one allow-listed program without a shell and cap retained output."""
    allowed_executable = TOOL_ALLOWLIST.get(tool_name)
    if allowed_executable is None:
        raise ToolRunError(f"Tool {tool_name!r} is not allow-listed.")
    executable = shutil.which(allowed_executable)
    if executable is None:
        raise ToolRunError(f"Tool {tool_name!r} is not installed.")
    if timeout_seconds <= 0 or max_output_bytes <= 0:
        raise ToolRunError("Timeout and output limits must be positive.")
    if any(not isinstance(arg, str) or "\x00" in arg for arg in args):
        raise ToolRunError("Tool arguments must be plain strings without NUL bytes.")
    command = (executable, *args)
    child_env = os.environ.copy()
    for proxy_name in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        child_env.pop(proxy_name, None)
    try:
        process = subprocess.Popen(
            list(command),
            shell=False,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=child_env,
        )
    except OSError as exc:
        raise ToolRunError(f"Could not start {tool_name}: {exc.strerror or 'execution failed'}") from exc

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_state = {"size": 0, "truncated": 0}
    stderr_state = {"size": 0, "truncated": 0}
    assert process.stdout is not None and process.stderr is not None
    readers = [
        threading.Thread(target=_read_bounded, args=(process.stdout, max_output_bytes, stdout_chunks, stdout_state)),
        threading.Thread(target=_read_bounded, args=(process.stderr, max_output_bytes, stderr_chunks, stderr_state)),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    cancelled = False
    try:
        deadline = time.monotonic() + timeout_seconds
        while process.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _kill_process_group(process)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _kill_process_group(process)
                break
            try:
                process.wait(timeout=min(0.2, remaining))
            except subprocess.TimeoutExpired:
                continue
    except KeyboardInterrupt:
        _kill_process_group(process)
        raise
    finally:
        for reader in readers:
            reader.join(timeout=2)

    return ProcessResult(
        command=command,
        returncode=process.returncode if process.returncode is not None else -1,
        stdout=b"".join(stdout_chunks),
        stderr=b"".join(stderr_chunks),
        timed_out=timed_out,
        truncated=bool(stdout_state["truncated"] or stderr_state["truncated"]),
        cancelled=cancelled,
    )
