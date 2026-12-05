from pathlib import Path

from vibeaudit.scope import ScopeTarget
from vibeaudit.models import ScanRun
from vibeaudit.pipeline import _add_tool_results, _tool_run
from vibeaudit.runner import ProcessResult
from vibeaudit.settings import load_settings
from vibeaudit.tools.ffuf import Ffuf
from vibeaudit.tools.nikto import Nikto
from vibeaudit.tools.nmap import Nmap
from vibeaudit.tools.subfinder import Subfinder


FIXTURES = Path(__file__).parent / "fixtures"
LAB = ScopeTarget("lab", "http://127.0.0.1:3000", "lab", 3, True)


def test_nmap_parses_open_ports_and_versions_only():
    records = Nmap().parse((FIXTURES / "nmap.xml").read_bytes())
    assert [(item["port"], item["service"]) for item in records] == [(443, "https"), (22, "ssh")]
    assert records[0]["product"] == "nginx"
    assert records[0]["version"] == "1.24.0"
    assert "--version-light" in Nmap().build_command(LAB, Path("unused"), 60)
    assert "-oX" in Nmap().build_command(LAB, Path("unused"), 60)


def test_valid_nmap_output_with_no_open_ports_is_not_a_parse_failure(tmp_path, monkeypatch):
    output = b'<?xml version="1.0"?><nmaprun><host><status state="up"/><ports/></host><runstats/></nmaprun>'
    monkeypatch.setattr(Nmap, "is_available", lambda _self: True)
    monkeypatch.setattr(
        "vibeaudit.pipeline.run_tool",
        lambda *_args, **_kwargs: ProcessResult(("nmap",), 0, output, b""),
    )
    settings = {
        "defaults": {"max_output_bytes": 4096, "request_timeout_seconds": 8, "tool_timeout_seconds": 30},
        "tool_timeouts": {"nmap": 75},
    }

    status, records, _raw_data = _tool_run("nmap", LAB, tmp_path, settings, None)

    assert status.status == "done"
    assert records == []


def test_nmap_runner_timeout_allows_its_host_timeout_to_finish():
    args = Nmap().build_command(LAB, Path("unused"), 60)
    host_timeout = int(args[args.index("--host-timeout") + 1].removesuffix("s"))
    assert load_settings()["tool_timeouts"]["nmap"] > host_timeout


def test_subfinder_jsonl_parser():
    records = Subfinder().parse((FIXTURES / "subfinder.jsonl").read_bytes())
    assert [record["hostname"] for record in records] == ["api.example.test", "shop.example.test"]


def test_ffuf_jsonl_parser_keeps_paths_and_statuses():
    records = Ffuf().parse((FIXTURES / "ffuf.jsonl").read_bytes())
    assert records == [
        {"path": "/admin", "status": 200, "length": 1834},
        {"path": "/backup.zip", "status": 403, "length": 82},
    ]
    args = Ffuf().build_command(LAB, Path("/tmp/paths.txt"), 40)
    assert args[args.index("-rate") + 1] == "3"
    assert args[args.index("-maxtime") + 1] == "40"
    assert "-r" not in args


def test_nikto_json_parser():
    records = Nikto().parse((FIXTURES / "nikto.json").read_bytes())
    assert records[0] == {
        "id": "fixture-1", "method": "GET", "path": "/robots.txt",
        "message": "Sample informational check", "references": "",
    }
    run = ScanRun(target_name="lab", target_url=LAB.url, level=2)
    _add_tool_results(run, "nikto", records)
    outdated = next(item for item in run.findings if item.finding_type == "outdated_software_version")
    assert "nginx/1.18.0" in outdated.evidence_masked


def test_level_two_sequence_is_nmap_first_and_tools_run_one_at_a_time(local_scope_files, weak_server, tmp_path, monkeypatch):
    import vibeaudit.pipeline as pipeline
    from vibeaudit.runner import ProcessResult
    from vibeaudit.tools.ffuf import Ffuf
    from vibeaudit.tools.nikto import Nikto
    from vibeaudit.tools.nmap import Nmap

    scope_path, settings_path, _url = local_scope_files
    _base_url, _responder, transport = weak_server
    calls = []
    fixture_map = {
        "nmap": (FIXTURES / "nmap.xml").read_bytes(),
        "ffuf": (FIXTURES / "ffuf.jsonl").read_bytes(),
        "nikto": (FIXTURES / "nikto.json").read_bytes(),
    }

    def fake_run_tool(name, args, **kwargs):
        calls.append(name)
        data = fixture_map[name]
        if name == "nikto":
            output_path = Path(args[args.index("-output") + 1])
            with output_path.open("wb") as pipe:
                pipe.write(data)
            data = b""
        return ProcessResult(tuple(args), 0, data, b"")

    monkeypatch.setattr(pipeline, "run_tool", fake_run_tool)
    monkeypatch.setattr(Nmap, "is_available", lambda self: True)
    monkeypatch.setattr(Ffuf, "is_available", lambda self: True)
    monkeypatch.setattr(Nikto, "is_available", lambda self: True)
    run = pipeline.scan_target(
        "fixture-lab", 2,
        scope_path=scope_path,
        settings_path=settings_path,
        database_path=tmp_path / "scan.sqlite3",
        audit_path=tmp_path / "audit.jsonl",
        http_transport=transport,
        ai_enabled=False,
    )
    assert calls == ["nmap", "ffuf", "nikto"]
    assert [item.name for item in run.tools] == ["nmap", "subfinder", "python-checks", "ffuf", "nikto", "gemini"]
    assert run.tools[1].status == "skipped"
    assert any(item.get("kind") == "service" and item.get("product") == "nginx" for item in run.observations)
    assert any(item.get("kind") == "path" and item.get("path") == "/admin" for item in run.observations)
    assert any(item.finding_type == "public_metrics_endpoint" for item in run.findings)
    assert any(item.finding_type == "outdated_software_version" for item in run.findings)
