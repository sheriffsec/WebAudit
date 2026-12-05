"""Sequential, local-scope scan coordinator."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

from vibeaudit.audit_log import DEFAULT_AUDIT_PATH, write_scan_event
from vibeaudit.ai.explainer import add_run_explanations
from vibeaudit.ai.settings import load_ai_settings
from vibeaudit.ai.version_research import research_run_versions
from vibeaudit.checks.http import HttpContext
from vibeaudit.checks.javascript_secrets import check_javascript_secrets
from vibeaudit.checks.metrics import check_public_metrics
from vibeaudit.checks.public_files import check_public_files
from vibeaudit.checks.security_headers import check_security_headers
from vibeaudit.checks.tech_disclosure import check_tech_disclosure
from vibeaudit.masking import mask_model, mask_text
from vibeaudit.models import Finding, ScanRun, ToolStatus, utc_now
from vibeaudit.report import render_report
from vibeaudit.runner import ToolRunError, run_tool
from vibeaudit.scope import DEFAULT_SCOPE_PATH, ScopeError, ScopeTarget, authorize_scan, get_target
from vibeaudit.settings import DEFAULT_SETTINGS_PATH, load_settings
from vibeaudit.storage import DEFAULT_DATABASE_PATH, Storage
from vibeaudit.tools.ffuf import Ffuf
from vibeaudit.tools.nikto import Nikto
from vibeaudit.tools.nmap import Nmap
from vibeaudit.tools.subfinder import Subfinder
from vibeaudit.tools.whatweb import WhatWeb
from vibeaudit.versioning import assess_version, nginx_version_from_header, version_finding_evidence


PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTENT_PATHS = PROJECT_ROOT / "config" / "content_paths.txt"
REMOTE_PORTS = {22, 3389, 5900}
ProgressCallback = Callable[[ScanRun], None]


class ScanError(RuntimeError):
    """Raised when a scan request cannot safely run."""


def _masked_header_summary(snapshot) -> dict[str, Any]:
    excluded = {"set-cookie", "cookie", "authorization", "proxy-authenticate"}
    headers = {
        key: mask_text(value)[:300]
        for key, value in snapshot.headers.items()
        if key.lower() not in excluded
    }
    return {"url": snapshot.url, "status_code": snapshot.status_code, "headers": headers, "body_saved": False}


def _set_status(run: ScanRun, name: str, state: str, reason: str | None = None) -> ToolStatus:
    status = next((item for item in run.tools if item.name == name), None)
    if status is None:
        status = ToolStatus(name=name)
        run.tools.append(status)
    status.status = state  # type: ignore[assignment]
    status.reason = reason
    if state == "running":
        status.started_at = utc_now()
    elif state in {"done", "skipped", "failed"}:
        status.finished_at = utc_now()
    return status


def _save_progress(store: Storage, run: ScanRun, callback: ProgressCallback | None) -> None:
    safe_run = store.save_run(run)
    if callback is not None:
        callback(safe_run)


def _save_raw(raw_dir: Path, name: str, data: bytes, max_bytes: int) -> str:
    raw_ref = f"runs/{raw_dir.parent.name}/raw/{name}.json"
    raw_dir.mkdir(parents=True, exist_ok=True)
    masked = mask_text(data[:max_bytes].decode("utf-8", errors="replace"))
    (raw_dir / f"{name}.json").write_text(masked[:max_bytes], encoding="utf-8")
    return raw_ref


def _drain_fifo(path: Path, max_bytes: int) -> tuple[int, threading.Thread, bytearray]:
    os.mkfifo(path, 0o600)
    guard = os.open(path, os.O_RDWR | os.O_NONBLOCK)
    output_buffer = bytearray()

    def drain() -> None:
        with path.open("rb", buffering=0) as pipe:
            while True:
                chunk = pipe.read(65536)
                if not chunk:
                    return
                room = max_bytes - len(output_buffer)
                if room > 0:
                    output_buffer.extend(chunk[:room])

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    return guard, reader, output_buffer


def _run_whatweb(
    target: ScopeTarget,
    run_dir: Path,
    settings: dict[str, Any],
    cancel_event: threading.Event | None,
) -> tuple[ToolStatus, list[dict[str, object]]]:
    wrapper = WhatWeb()
    status = ToolStatus(name=wrapper.name, status="waiting")
    if not wrapper.is_available():
        status.status = "skipped"
        status.reason = "WhatWeb is not installed."
        return status, []

    defaults = settings["defaults"]
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    status.status = "running"
    status.started_at = utc_now()
    max_bytes = int(defaults["max_output_bytes"])
    try:
        with tempfile.TemporaryDirectory(prefix="vibeaudit-whatweb-") as temp_dir:
            output_fifo = Path(temp_dir) / "whatweb.json"
            guard, reader, output_buffer = _drain_fifo(output_fifo, max_bytes)
            try:
                args = wrapper.build_command(target, output_fifo, int(defaults["request_timeout_seconds"]))
                result = run_tool(
                    wrapper.name,
                    args,
                    timeout_seconds=float(settings.get("tool_timeouts", {}).get("whatweb", defaults["tool_timeout_seconds"])),
                    max_output_bytes=max_bytes,
                    cancel_event=cancel_event,
                )
            finally:
                os.close(guard)
                reader.join(timeout=2)
            raw_data = bytes(output_buffer) or result.stdout
            _save_raw(raw_dir, wrapper.name, raw_data, max_bytes)
            if result.cancelled:
                status.status, status.reason = "skipped", "Scan stopped by the user."
            elif result.timed_out:
                status.status, status.reason = "failed", "WhatWeb reached its configured time limit."
            elif result.truncated:
                status.status, status.reason = "failed", "WhatWeb output exceeded the configured size limit."
            elif result.returncode != 0:
                status.status, status.reason = "failed", "WhatWeb did not complete successfully."
            else:
                records = wrapper.parse(raw_data)
                if raw_data and not records:
                    status.status, status.reason = "failed", "WhatWeb output could not be parsed as JSON."
                else:
                    status.status, status.reason = "done", None
                    return status, records
    except (ToolRunError, OSError) as exc:
        status.status = "skipped" if "not installed" in str(exc) else "failed"
        status.reason = mask_text(str(exc))[:200]
    status.finished_at = utc_now()
    return status, []


def _tool_run(
    name: str,
    target: ScopeTarget,
    run_dir: Path,
    settings: dict[str, Any],
    cancel_event: threading.Event | None,
) -> tuple[ToolStatus, list[dict[str, object]], bytes]:
    wrappers = {"nmap": Nmap(), "subfinder": Subfinder(), "ffuf": Ffuf(), "nikto": Nikto()}
    wrapper = wrappers[name]
    status = ToolStatus(name=name, status="waiting")
    if not wrapper.is_available():
        status.status = "skipped"
        status.reason = f"{name} is not installed."
        return status, [], b""
    if name == "subfinder" and target.is_loopback:
        status.status = "skipped"
        status.reason = "Passive subdomain discovery does not apply to a localhost lab."
        return status, [], b""

    defaults = settings["defaults"]
    max_bytes = int(defaults["max_output_bytes"])
    temp_folder = None
    fifo_guard = None
    fifo_reader = None
    fifo_buffer = bytearray()
    try:
        temp_folder = tempfile.TemporaryDirectory(prefix=f"vibeaudit-{name}-")
        temp_path = Path(temp_folder.name) / ("output.json" if name == "nikto" else "paths.txt")
        if name == "nikto":
            fifo_guard, fifo_reader, fifo_buffer = _drain_fifo(temp_path, max_bytes)
        elif name == "ffuf":
            temp_path.write_text(CONTENT_PATHS.read_text(encoding="utf-8"), encoding="utf-8")
        args = wrapper.build_command(target, temp_path, int(defaults["request_timeout_seconds"]))
        status.status = "running"
        status.started_at = utc_now()
        result = run_tool(
            name,
            args,
            timeout_seconds=float(settings.get("tool_timeouts", {}).get(name, defaults["tool_timeout_seconds"])),
            max_output_bytes=max_bytes,
            cancel_event=cancel_event,
        )
        if fifo_guard is not None:
            os.close(fifo_guard)
            fifo_guard = None
            assert fifo_reader is not None
            fifo_reader.join(timeout=2)
        raw_data = bytes(fifo_buffer) if name == "nikto" else result.stdout
        raw_dir = run_dir / "raw"
        _save_raw(raw_dir, name, raw_data or result.stderr, max_bytes)
        if result.cancelled:
            status.status, status.reason = "skipped", "Scan stopped by the user."
            records: list[dict[str, object]] = []
        elif result.timed_out:
            status.status, status.reason = "failed", f"{name} reached its configured time limit."
            records = []
        elif result.truncated:
            status.status, status.reason = "failed", f"{name} output exceeded the configured size limit."
            records = []
        elif result.returncode != 0:
            status.status, status.reason = "failed", f"{name} did not complete successfully."
            records = []
        else:
            records = wrapper.parse(raw_data)
            valid_empty_nmap_result = isinstance(wrapper, Nmap) and wrapper.has_complete_output(raw_data)
            if raw_data and not records and name != "nikto" and not valid_empty_nmap_result:
                status.status, status.reason = "failed", f"{name} output could not be parsed."
                records = []
            else:
                status.status, status.reason = "done", None
        status.finished_at = utc_now()
        return status, records, raw_data
    except (ToolRunError, OSError, ValueError) as exc:
        status.status = "skipped" if "not installed" in str(exc) else "failed"
        status.reason = mask_text(str(exc))[:200]
        status.finished_at = utc_now()
        return status, [], b""
    finally:
        if fifo_guard is not None:
            os.close(fifo_guard)
            if fifo_reader is not None:
                fifo_reader.join(timeout=1)
        if temp_folder is not None:
            temp_folder.cleanup()


def _add_tool_results(run: ScanRun, tool_name: str, records: list[dict[str, object]]) -> None:
    if tool_name == "nmap":
        for record in records:
            port = int(record.get("port", 0))
            protocol = str(record.get("protocol", ""))
            service = str(record.get("service", ""))
            product = str(record.get("product", ""))
            version = str(record.get("version", ""))
            extra = str(record.get("extra", ""))
            run.observations.append({
                "kind": "service",
                "port": port,
                "protocol": protocol,
                "service": service,
                "product": product,
                "version": version,
                "extra": extra,
                "version_status": "Version shown by Nmap; current support status was not checked." if version else "Nmap did not identify a version.",
            })
            version_info = assess_version(product, version) if version else None
            if version_info is not None:
                version_info["port"] = port
                version_info["protocol"] = protocol
                run.observations.append(version_info)
                run.observations[-2]["version_status"] = str(version_info["version_status"])
                if version_info["older_than_upstream"] is True:
                    display_name = str(version_info["product"])
                    detected = str(version_info["detected_version"])
                    latest = str(version_info["latest_version"])
                    run.findings.append(Finding(
                        run_id=run.id,
                        tools=["nmap"],
                        finding_type="tech_version_disclosure",
                        title=f"{display_name} {detected} is older than the latest checked upstream version ({latest}).",
                        severity="info",
                        url=run.target_url,
                        evidence_masked=mask_text(version_finding_evidence(version_info))[:300],
                        cwe=200,
                        attack_techniques=["T1592.002 Gather Victim Host Information: Software"],
                        level=run.level,
                    ))
            if port in REMOTE_PORTS:
                detail = " ".join(value for value in (product, version, service) if value)
                run.findings.append(Finding(
                    run_id=run.id,
                    tools=["nmap"],
                    finding_type="open_remote_access_port",
                    title=f"Remote-access port {port}/{protocol} is open.",
                    severity="info",
                    url=run.target_url,
                    evidence_masked=mask_text(detail or f"Port {port}/{protocol} is open.")[:300],
                    attack_techniques=["T1133 External Remote Services"],
                    level=run.level,
                ))
    elif tool_name == "subfinder":
        for record in records:
            run.observations.append({"kind": "subdomain", **record, "note": "Informational only; never added to scan scope."})
    elif tool_name == "ffuf":
        for record in records:
            run.observations.append({"kind": "path", **record, "note": "Path responded; a response alone does not prove exposure."})
    elif tool_name == "nikto":
        for record in records:
            path = str(record.get("path") or "/")
            message = mask_text(str(record.get("message", "")))[:300]
            outdated = "outdated" in message.lower() and "current is at least" in message.lower()
            run.findings.append(Finding(
                run_id=run.id,
                tools=["nikto"],
                finding_type="outdated_software_version" if outdated else "nikto_observation",
                title="Nikto's installed checks report this software version may be outdated." if outdated else "Nikto reported a web-server check.",
                severity="info",
                url=path if path.startswith("/") else "/",
                evidence_masked=message,
                level=run.level,
            ))


def _gemini_skip_reason(settings: dict[str, str], *, enabled: bool, stopped: bool) -> str:
    if stopped:
        return "Scan stopped before Gemini explanations were ready; built-in explanations are shown."
    if not enabled:
        return "Gemini explanations were turned off for this scan; built-in explanations are shown."

    missing: list[str] = []
    if not settings.get("AI_API_KEY", "").strip():
        missing.append("AI_API_KEY")
    if not settings.get("AI_MODEL", "").strip():
        missing.append("AI_MODEL")
    provider = settings.get("AI_PROVIDER", "gemini").strip().lower()
    if provider not in {"", "gemini"}:
        missing.append("AI_PROVIDER=gemini")
    if missing:
        return f"Gemini is not configured: set {', '.join(missing)} in .env; built-in explanations are shown."
    return "Gemini could not respond; built-in explanations are shown."


def scan_target(
    target_name: str,
    level: int,
    *,
    typed_target_confirmation: str = "",
    deep_confirmation: str = "",
    scope_path: Path = DEFAULT_SCOPE_PATH,
    settings_path: Path = DEFAULT_SETTINGS_PATH,
    database_path: Path = DEFAULT_DATABASE_PATH,
    audit_path: Path = DEFAULT_AUDIT_PATH,
    http_transport: httpx.BaseTransport | None = None,
    owner_id: str | None = None,
    run_id: str | None = None,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
    ai_enabled: bool = True,
    version_research_enabled: bool = True,
) -> ScanRun:
    target = get_target(target_name, scope_path)
    authorize_scan(
        target,
        level,
        typed_target_confirmation=typed_target_confirmation,
        deep_confirmation=deep_confirmation,
    )
    if level not in {1, 2}:
        raise ScanError("The MVP supports Level 1 and Level 2 scans only.")

    settings = load_settings(settings_path)
    tool_names = ["nmap", "subfinder", "python-checks", "ffuf", "nikto", "gemini"] if level == 2 else ["python-checks", "whatweb", "gemini"]
    run = ScanRun(
        id=run_id or ScanRun(target_name=target.name, target_url=target.url, level=level).id,
        target_name=target.name,
        target_url=target.url,
        level=level,
        status="running",
        tools=[ToolStatus(name=name, status="waiting") for name in tool_names],
        owner_id=owner_id,
    )
    run_dir = (database_path.parent / "runs" / run.id).resolve()
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    store = Storage(database_path)
    run = store.save_run(run)
    confirmation_record = "typed-domain-match" if target.target_type == "owned" else "lab-preapproved"
    write_scan_event(target=target.url, level=level, tools=tool_names, confirmation=confirmation_record, status="started", path=audit_path)
    _save_progress(store, run, progress_callback)

    if level == 2:
        for tool_name in ("nmap", "subfinder"):
            if cancel_event is not None and cancel_event.is_set():
                _set_status(run, tool_name, "skipped", "Scan stopped by the user.")
                continue
            current = _set_status(run, tool_name, "running")
            del current
            _save_progress(store, run, progress_callback)
            status, records, _raw_data = _tool_run(tool_name, target, run_dir, settings, cancel_event)
            run.tools[tool_names.index(tool_name)] = status
            _add_tool_results(run, tool_name, records)
            _save_progress(store, run, progress_callback)

    python_status = _set_status(run, "python-checks", "running")
    _save_progress(store, run, progress_callback)
    context = HttpContext(
        target,
        timeout_seconds=float(settings["defaults"]["request_timeout_seconds"]),
        requests_per_second=float(settings["defaults"]["requests_per_second"]),
        transport=http_transport,
    )
    try:
        if cancel_event is not None and cancel_event.is_set():
            python_status.status = "skipped"
            python_status.reason = "Scan stopped by the user."
        else:
            homepage = context.get_path("/")
            findings: list[Finding] = []
            findings.extend(check_security_headers(homepage, target, run.id))
            findings.extend(check_tech_disclosure(homepage, target, run.id))
            findings.extend(check_public_files(context, target, run.id))
            findings.extend(check_javascript_secrets(context, homepage, target, run.id))
            findings.extend(check_public_metrics(context, target, run.id))
            for finding in findings:
                finding.level = level
                finding.raw_ref = f"runs/{run.id}/raw/python-checks.json"
                if finding.finding_type == "tech_version_disclosure":
                    detected_nginx = nginx_version_from_header(finding.evidence_masked)
                    version_info = assess_version("nginx", detected_nginx or "") if detected_nginx else None
                    if version_info is not None:
                        version_info["path"] = "/"
                        run.observations.append(version_info)
                        if version_info["older_than_upstream"] is True:
                            finding.title = (
                                f"NGINX {version_info['detected_version']} is older than the latest checked "
                                f"stable upstream version ({version_info['latest_version']})."
                            )
                            finding.evidence_masked = mask_text(
                                f"{finding.evidence_masked}; {version_finding_evidence(version_info)}"
                            )[:1000]
                run.findings.append(finding)
            raw_record = {
                "homepage": _masked_header_summary(homepage),
                "check_count": 4,
                "response_bodies_saved": False,
            }
            (raw_dir / "python-checks.json").write_text(json.dumps(raw_record, indent=2), encoding="utf-8")
            python_status.status = "done"
            python_status.reason = None
    except (httpx.HTTPError, OSError, ScopeError) as exc:
        python_status.status = "failed"
        python_status.reason = "The configured local target could not be checked safely or did not respond."
        run.status = "failed"
        run.error = python_status.reason
        run.finished_at = utc_now()
        context.close()
        _save_progress(store, run, progress_callback)
        write_scan_event(target=target.url, level=level, tools=["python-checks"], confirmation=confirmation_record, status="failed", path=audit_path)
        return run
    finally:
        context.close()
    python_status.finished_at = utc_now()
    _save_progress(store, run, progress_callback)

    if level == 2:
        for tool_name in ("ffuf", "nikto"):
            if cancel_event is not None and cancel_event.is_set():
                _set_status(run, tool_name, "skipped", "Scan stopped by the user.")
                _save_progress(store, run, progress_callback)
                continue
            _set_status(run, tool_name, "running")
            _save_progress(store, run, progress_callback)
            status, records, _raw_data = _tool_run(tool_name, target, run_dir, settings, cancel_event)
            run.tools[tool_names.index(tool_name)] = status
            _add_tool_results(run, tool_name, records)
            _save_progress(store, run, progress_callback)
    else:
        status, _records = _run_whatweb(target, run_dir, settings, cancel_event)
        run.tools[tool_names.index("whatweb")] = status
        _save_progress(store, run, progress_callback)

    ai_status = _set_status(run, "gemini", "running")
    _save_progress(store, run, progress_callback)
    ai_config = load_ai_settings()
    provider = ai_config.get("AI_PROVIDER", "gemini").strip().lower()
    ai_ready = bool(ai_config.get("AI_API_KEY", "").strip() and ai_config.get("AI_MODEL", "").strip() and provider in {"", "gemini"})
    if ai_enabled and ai_ready and not (cancel_event is not None and cancel_event.is_set()):
        run = add_run_explanations(run, enabled=True)
        research_run_versions(run, enabled=version_research_enabled)
        if any(item.get("source") == "Gemini" for item in run.ai_explanations.values()):
            ai_status.status, ai_status.reason = "done", None
        else:
            ai_status.status, ai_status.reason = "skipped", "Gemini could not respond; built-in explanations are shown."
    else:
        run = add_run_explanations(run, enabled=False)
        ai_status.status = "skipped"
        ai_status.reason = _gemini_skip_reason(
            ai_config,
            enabled=ai_enabled,
            stopped=cancel_event is not None and cancel_event.is_set(),
        )
    ai_status.finished_at = utc_now()
    _save_progress(store, run, progress_callback)

    stopped = cancel_event is not None and cancel_event.is_set()
    if stopped:
        for tool in run.tools:
            if tool.status in {"waiting", "running"}:
                tool.status = "skipped"
                tool.reason = "Scan stopped by the user."
                tool.finished_at = utc_now()
        run.status = "stopped"
        audit_status = "stopped"
    else:
        run.status = "completed"
        audit_status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    run = store.save_run(mask_model(run))
    render_report(run, run_dir / "report.html")
    write_scan_event(
        target=target.url,
        level=level,
        tools=[tool.name for tool in run.tools],
        confirmation=confirmation_record,
        status=audit_status,
        path=audit_path,
    )
    if progress_callback is not None:
        progress_callback(run)
    return run
