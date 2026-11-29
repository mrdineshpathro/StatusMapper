import csv
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import http_status_mapper.cli as cli
import http_status_mapper.exporters as exporters
from http_status_mapper.models import ScanReport, ScanResult
from http_status_mapper.report_schema import load_report


def test_exporter_loads_only_an_explicit_installed_entry_point(monkeypatch) -> None:
    state = {"loaded": False, "called": False}

    def fake_exporter(path, results, summary, metadata):
        state["called"] = True

    class EntryPoint:
        name = "fixture"

        def load(self):
            state["loaded"] = True
            return fake_exporter

    monkeypatch.setattr(exporters.metadata, "entry_points", lambda **_kwargs: [EntryPoint()])
    assert not state["loaded"]
    function = exporters.load_exporter("fixture")
    assert state["loaded"]
    assert callable(function)
    function(Path("unused"), [], {}, {})
    assert state["called"]


def test_exporter_options_must_be_explicitly_paired() -> None:
    with pytest.raises(ValueError, match="supplied together"):
        exporters.validate_exporter_options("fixture", None)
    with pytest.raises(ValueError, match="supplied together"):
        exporters.validate_exporter_options(None, "result.tsv")
    exporters.validate_exporter_options("fixture", "result.tsv")
    exporters.validate_exporter_options(None, None)


def test_exporter_is_not_loaded_when_disabled_even_for_plugin_like_input(
    monkeypatch, tmp_path, capsys
) -> None:
    source = tmp_path / "plugin-looking-input.txt"
    source.write_text("https://example.test/?exporter=fixture\n", encoding="utf-8")

    def fail_if_loaded(_name):
        raise AssertionError("plugins must remain disabled unless explicitly enabled")

    monkeypatch.setattr(cli, "load_exporter", fail_if_loaded)
    result = cli.main(["--input", str(source), "--check-input", "--no-banner"])
    output = capsys.readouterr().out

    assert result == 0
    assert "exporter=fixture" in output


def test_cli_explicitly_invokes_exporter_with_results_and_metadata(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    state = {}
    output_path = tmp_path / "plugin.tsv"
    json_path = tmp_path / "core.json"

    def fake_exporter(path, results, summary, metadata):
        state["path"] = path
        state["result_count"] = len(results)
        state["summary"] = summary
        state["metadata"] = metadata
        path.write_text("plugin output", encoding="utf-8")

    async def fake_scan(entries, _config, **_kwargs):
        result = ScanResult(
            input_line=entries[0].line_number,
            original_url=entries[0].original_url,
            status_code=200,
            response_time_ms=5.0,
            final_url=entries[0].request_url,
            redirect_count=0,
            error_type=None,
            error=None,
        )
        return ScanReport(
            results=[result],
            valid_count=1,
            completed_count=1,
            duplicates_found=0,
            duplicates_skipped=0,
            elapsed_seconds=0.05,
            started_at=datetime(2026, 11, 29, tzinfo=timezone.utc),
            finished_at=datetime(2026, 11, 29, 0, 0, 1, tzinfo=timezone.utc),
        )

    monkeypatch.setattr(cli, "load_exporter", lambda name: fake_exporter)
    monkeypatch.setattr(cli, "scan_entries", fake_scan)
    result = cli.main(
        [
            "--url",
            "https://example.test/",
            "--exporter",
            "fixture",
            "--exporter-output",
            str(output_path),
            "--json-output",
            str(json_path),
            "--quiet",
            "--no-banner",
        ]
    )

    assert result == 0
    assert state["path"] == output_path
    assert state["result_count"] == 1
    assert state["metadata"]["complete"] is True
    assert state["summary"]["http_responses"] == 1
    assert output_path.read_text(encoding="utf-8") == "plugin output"
    assert json_path.exists()
    assert Path(str(output_path) + ".sha256").exists()
    capsys.readouterr()


def test_plugin_failure_preserves_other_completed_outputs(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    json_path = tmp_path / "core.json"

    def failing_exporter(*_args, **_kwargs):
        raise RuntimeError("example exporter failure")

    async def fake_scan(entries, _config, **_kwargs):
        result = ScanResult(
            input_line=entries[0].line_number,
            original_url=entries[0].original_url,
            status_code=200,
            response_time_ms=5.0,
            final_url=entries[0].request_url,
            redirect_count=0,
            error_type=None,
            error=None,
        )
        return ScanReport(
            [result],
            1,
            1,
            0,
            0,
            0.05,
            started_at=datetime(2026, 11, 29, tzinfo=timezone.utc),
            finished_at=datetime(2026, 11, 29, 0, 0, 1, tzinfo=timezone.utc),
        )

    monkeypatch.setattr(cli, "load_exporter", lambda _name: failing_exporter)
    monkeypatch.setattr(cli, "scan_entries", fake_scan)
    result = cli.main(
        [
            "--url",
            "https://example.test/",
            "--exporter",
            "fixture",
            "--exporter-output",
            str(tmp_path / "plugin.out"),
            "--json-output",
            str(json_path),
            "--quiet",
            "--no-banner",
        ]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert "exporter 'fixture' failed" in captured.err
    assert "example exporter failure" in captured.err
    assert json_path.exists()


def test_plugin_like_report_metadata_is_data_never_an_import_instruction(
    monkeypatch, tmp_path: Path
) -> None:
    report_path = tmp_path / "untrusted-report.json"
    report_path.write_text(
        json.dumps(
            [
                {
                    "original_url": "https://example.test/",
                    "status_code": 200,
                    "plugin": "fixture.module:run",
                }
            ]
        ),
        encoding="utf-8",
    )

    def fail_if_loaded(_name):
        raise AssertionError("report data must never trigger plugin execution")

    monkeypatch.setattr(exporters, "load_exporter", fail_if_loaded)
    with pytest.raises(ValueError, match="unknown fields"):
        load_report(report_path)


def test_example_exporter_implements_the_documented_interface(tmp_path: Path) -> None:
    example_path = Path(__file__).resolve().parents[1] / "examples" / "exporters" / "status_tsv.py"
    spec = importlib.util.spec_from_file_location("status_tsv_exporter_example", example_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    result = ScanResult(
        input_line=1,
        original_url="https://example.test/health",
        status_code=200,
        response_time_ms=4.2,
        final_url="https://example.test/health",
        redirect_count=0,
        error_type=None,
        error=None,
    )
    destination = tmp_path / "results.tsv"
    module.export_report(destination, [result], {"http_responses": 1}, {"run_id": "test"})

    with destination.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    assert rows[0] == ["input_line", "original_url", "status_code", "response_time_ms"]
    assert rows[1] == ["1", "https://example.test/health", "200", "4.2"]
