import json
from datetime import datetime, timezone
from pathlib import Path

import http_status_mapper.cli as cli
from http_status_mapper.models import ScanReport, ScanResult
from http_status_mapper.output import write_full_report_json
from http_status_mapper.trends import build_trends, load_history_reports, write_trends_json


def _result(url: str, status: int, response_time: float, error: str | None = None) -> ScanResult:
    return ScanResult(
        input_line=1,
        original_url=url,
        status_code=status,
        response_time_ms=response_time,
        final_url=url,
        redirect_count=0,
        error_type=error,
        error=None,
    )


def _write_report(path: Path, started: str, run_id: str, results: list[ScanResult]) -> None:
    write_full_report_json(
        path,
        results,
        {"http_responses": len(results)},
        {
            "run_id": run_id,
            "started_at": started,
            "result_fields": ["original_url", "status_code", "response_time_ms", "error_type"],
        },
        fields=("original_url", "status_code", "response_time_ms", "error_type"),
    )


def test_duplicate_urls_in_one_report_do_not_manufacture_repeated_failures(tmp_path: Path) -> None:
    url = "https://example.test/unstable"
    history_path = tmp_path / "duplicate-history.json"
    _write_report(
        history_path,
        "2026-11-28T00:00:00Z",
        "run-one",
        [_result(url, 500, 100.0), _result(url, 503, 200.0)],
    )

    trends = build_trends(
        load_history_reports([history_path]),
        [_result(url, 200, 50.0)],
        {"run_id": "current", "started_at": "2026-11-29T00:00:00Z"},
    )
    item = trends["urls"][0]
    assert item["failure_count"] == 1
    assert item["repeated_failures"] is False
    assert item["status_varied_within_run"] is True
    assert item["points"][0]["observation_count"] == 2
    assert item["points"][0]["status_codes"] == [500, 503]
    assert item["points"][0]["response_time_ms"] == 150.0
    assert trends["summary"]["urls_with_within_run_status_variation"] == 1


def test_local_history_shows_status_timing_and_repeat_failure_trends(tmp_path: Path) -> None:
    failing_url = "https://example.test/health"
    unstable_url = "https://example.test/unstable"
    day_one = tmp_path / "day-one.json"
    day_two = tmp_path / "day-two.json"
    _write_report(
        day_one,
        "2026-11-27T00:00:00Z",
        "run-one",
        [_result(failing_url, 500, 100.0, "connection_error"), _result(unstable_url, 200, 10.0)],
    )
    _write_report(
        day_two,
        "2026-11-28T00:00:00Z",
        "run-two",
        [_result(failing_url, 500, 160.0, "connection_error"), _result(unstable_url, 404, 20.0)],
    )

    history = load_history_reports([day_two, day_one])
    trends = build_trends(
        history,
        [_result(failing_url, 200, 80.0), _result(unstable_url, 200, 30.0)],
        {"run_id": "current", "started_at": "2026-11-29T00:00:00Z"},
    )
    by_url = {item["url"]: item for item in trends["urls"]}
    failing = by_url[failing_url]
    unstable = by_url[unstable_url]

    assert [point["run_id"] for point in unstable["points"]] == ["run-one", "run-two", "current"]
    assert unstable["status_change_count"] == 2
    assert unstable["frequent_status_changes"] is True
    assert failing["failure_count"] == 2
    assert failing["repeated_failures"] is True
    assert failing["points"][-1]["response_time_delta_ms"] == -80.0
    assert trends["summary"]["reports_compared"] == 3
    assert trends["summary"]["urls_with_repeated_failures"] == 1

    trend_path = tmp_path / "trend.json"
    write_trends_json(trend_path, trends)
    assert '"schema_version": 1' in trend_path.read_text(encoding="utf-8")


def test_cli_validates_local_history_and_writes_trend_report(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    url = "https://example.test/health"
    history_path = tmp_path / "history.json"
    current_path = tmp_path / "current.json"
    trends_path = tmp_path / "trends.json"
    _write_report(
        history_path,
        "2026-11-28T00:00:00Z",
        "previous",
        [_result(url, 503, 40.0)],
    )

    async def fake_scan(entries, _config, **_kwargs):
        result = _result(entries[0].request_url, 200, 25.0)
        return ScanReport(
            results=[result],
            valid_count=1,
            completed_count=1,
            duplicates_found=0,
            duplicates_skipped=0,
            elapsed_seconds=0.1,
            started_at=datetime(2026, 11, 29, tzinfo=timezone.utc),
            finished_at=datetime(2026, 11, 29, 0, 0, 1, tzinfo=timezone.utc),
        )

    monkeypatch.setattr(cli, "scan_entries", fake_scan)
    result = cli.main(
        [
            "--url",
            url,
            "--history-json",
            str(history_path),
            "--trend-json",
            str(trends_path),
            "--report-json",
            str(current_path),
            "--quiet",
            "--no-banner",
        ]
    )

    assert result == 0
    trends = json.loads(trends_path.read_text(encoding="utf-8"))
    assert trends["summary"]["reports_compared"] == 2
    assert trends["urls"][0]["status_change_count"] == 1
    assert trends["urls"][0]["points"][-1]["status_code"] == 200
    assert trends["urls"][0]["points"][-1]["response_time_delta_ms"] == -15.0
    report = load_history_reports([current_path])[0]
    assert report.metadata["complete"] is True
    assert "Historical trends" in capsys.readouterr().out
    assert Path(str(trends_path) + ".sha256").exists()


def test_corrupt_history_fails_before_network_and_output_collision_is_rejected(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    history_path = tmp_path / "history.json"
    history_path.write_text("not valid JSON", encoding="utf-8")

    def fail_if_scanned(*_args, **_kwargs):
        raise AssertionError("invalid history must fail before any network request")

    monkeypatch.setattr(cli, "scan_entries", fail_if_scanned)
    result = cli.main(
        [
            "--url",
            "https://example.test/",
            "--history-json",
            str(history_path),
            "--trend-json",
            str(tmp_path / "trends.json"),
            "--no-banner",
        ]
    )
    assert result == 2
    assert "preflight failed" in capsys.readouterr().err

    history_path.write_text("[]", encoding="utf-8")
    result = cli.main(
        [
            "--url",
            "https://example.test/",
            "--history-json",
            str(history_path),
            "--report-json",
            str(history_path),
            "--no-banner",
            "--overwrite",
        ]
    )
    assert result == 2
    assert "must not be overwritten by an output or checksum" in capsys.readouterr().err
    assert history_path.read_text(encoding="utf-8") == "[]"
