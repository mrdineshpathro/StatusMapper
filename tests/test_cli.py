import asyncio
import errno
import hashlib
import json
import os
import signal
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path

import pytest

import http_status_mapper.cli as cli
from http_status_mapper.cli import build_parser
from http_status_mapper.models import ProgressSnapshot, ScanReport, ScanResult


def _complete_scan_report(entries, status_code: int = 200, response_time_ms: float = 12.5):
    results = [
        ScanResult(
            input_line=entry.line_number,
            original_url=entry.original_url,
            status_code=status_code,
            response_time_ms=response_time_ms,
            final_url=entry.request_url,
            redirect_count=0,
            error_type=None,
            error=None,
        )
        for entry in entries
        if entry.is_valid
    ]
    return ScanReport(
        results=results,
        valid_count=len(results),
        completed_count=len(results),
        duplicates_found=0,
        duplicates_skipped=0,
        elapsed_seconds=0.05,
        started_at=datetime(2026, 11, 29, tzinfo=timezone.utc),
        finished_at=datetime(2026, 11, 29, 0, 0, 1, tzinfo=timezone.utc),
    )


def test_legacy_async_runner_cancels_work_on_sigint() -> None:
    previous_handler = signal.getsignal(signal.SIGINT)

    async def pending_scan() -> str:
        loop = asyncio.get_running_loop()
        loop.call_later(0.01, signal.raise_signal, signal.SIGINT)
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            return "cancelled"
        raise AssertionError("scheduled SIGINT did not cancel the scan task")

    assert cli._run_with_legacy_sigint(pending_scan()) == "cancelled"
    assert signal.getsignal(signal.SIGINT) == previous_handler


@pytest.mark.parametrize(
    "option, value",
    [
        ("--concurrency", "0"),
        ("--requests-per-second", "1e-320"),
        ("--timeout", "0"),
        ("--timeout", "86401"),
        ("--retries", "-1"),
        ("--max-redirects", "0"),
        ("--max-urls", "0"),
    ],
)
def test_invalid_argument_values_exit_with_usage_error(option: str, value: str) -> None:
    parser = build_parser()

    with pytest.raises(SystemExit) as error:
        parser.parse_args(["--url", "https://example.com", option, value])

    assert error.value.code == 2


def test_trend_output_requires_history_and_exporter_requires_output() -> None:
    with pytest.raises(SystemExit) as trend_error:
        cli.main(["--url", "https://example.test/", "--trend-json", "trend.json"])
    assert trend_error.value.code == 2

    with pytest.raises(SystemExit) as exporter_error:
        cli.main(["--url", "https://example.test/", "--exporter", "installed-plugin"])
    assert exporter_error.value.code == 2


def test_cli_conservative_defaults() -> None:
    args = build_parser().parse_args(["--url", "https://example.com"])

    assert args.concurrency == 10
    assert args.per_host_concurrency == 2
    assert args.requests_per_second == 5.0
    assert args.per_host_requests_per_second == 2.0
    assert args.timeout == 10.0
    assert args.retries == 2
    assert args.backoff == 0.5
    assert args.max_backoff == 30.0
    assert args.retry_http_errors is False
    assert args.no_redirects is False
    assert args.max_redirects == 10
    assert args.no_verify_tls is False
    assert args.deduplicate is False
    assert args.rate_limit_action == "reduce"


def test_check_input_never_scans_and_no_banner_keeps_authorization_notice(
    monkeypatch, capsys
) -> None:
    def fail_if_scanned(*_args, **_kwargs):
        raise AssertionError("--check-input must not call the scanner")

    monkeypatch.setattr(cli, "scan_entries", fail_if_scanned)
    result = cli.main(
        [
            "--url",
            "ftp://alice:secret@example.test/?access_token=private",
            "--check-input",
            "--no-banner",
        ]
    )

    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert result == 1
    assert "HTTP STATUS MAPPER" not in captured.out
    assert "Scan only URLs you own or have explicit permission to test." in captured.out
    assert "[REDACTED]@example.test" in combined
    assert "secret" not in combined
    assert "private" not in combined


def test_no_verify_tls_emits_clear_warning_without_scanning(monkeypatch, capsys) -> None:
    def fail_if_scanned(*_args, **_kwargs):
        raise AssertionError("--dry-run must not call the scanner")

    monkeypatch.setattr(cli, "scan_entries", fail_if_scanned)
    result = cli.main(
        ["--url", "https://example.com/", "--dry-run", "--no-verify-tls", "--no-banner"]
    )

    captured = capsys.readouterr()
    assert result == 0
    assert "TLS certificate verification is disabled" in captured.err
    assert "no network requests were sent" in captured.out


def test_interactive_stdin_does_not_consume_url_lines_as_prompts(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli.sys, "stdin", StringIO("https://example.com/\n"))

    def fail_if_prompted(*_args, **_kwargs):
        raise AssertionError("interactive prompts must not consume --stdin")

    monkeypatch.setattr("builtins.input", fail_if_prompted)
    result = cli.main(["--stdin", "--interactive", "--check-input", "--no-banner"])

    captured = capsys.readouterr()
    assert result == 0
    assert "Using standard input" in captured.out
    assert "valid=1, invalid=0" in captured.out


def test_check_input_previews_valid_invalid_and_duplicate_entries(tmp_path, capsys) -> None:
    source = tmp_path / "urls.txt"
    source.write_text(
        "https://example.com/?access_token=private-value\n"
        "https://example.com/?access_token=private-value\n"
        "not-a-url\n",
        encoding="utf-8",
    )

    result = cli.main(["--input", str(source), "--check-input", "--deduplicate", "--no-banner"])

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert result == 1
    assert "valid=1, invalid=1, duplicates=1 (skipped=1)" in output
    assert "VALID line 1" in output
    assert "INVALID line 3" in output
    assert "DUPLICATE line 2" in output
    assert "private-value" not in output
    assert "%5BREDACTED%5D" in output


def test_startup_banner_contains_required_links(capsys) -> None:
    result = cli.main(["--url", "https://example.com/", "--check-input"])

    output = capsys.readouterr().out
    assert result == 0
    assert "HTTP STATUS MAPPER" in output
    assert "GitHub:    https://github.com/mrdineshpathro" in output
    assert "Instagram: https://www.instagram.com/mr_dineshpatro" in output
    assert "Support:   https://buymeacoffee.com/mrdineshpathro" in output
    assert "Scan only URLs you own or have explicit permission to test." in output


def test_existing_output_requires_explicit_overwrite_before_network(
    monkeypatch, tmp_path, capsys
) -> None:
    destination = tmp_path / "existing.json"
    destination.write_text("keep this report", encoding="utf-8")

    def fail_if_scanned(*_args, **_kwargs):
        raise AssertionError("overwrite refusal must happen before any network request")

    monkeypatch.setattr(cli, "scan_entries", fail_if_scanned)
    result = cli.main(
        ["--url", "https://example.test/", "--json-output", str(destination), "--no-banner"]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert "already exists" in captured.err
    assert "--overwrite" in captured.err
    assert destination.read_text(encoding="utf-8") == "keep this report"


def test_overwrite_replaces_report_and_checksum_only_with_explicit_flag(
    monkeypatch, tmp_path, capsys
) -> None:
    destination = tmp_path / "result.json"
    report_path = tmp_path / "report.json"
    sidecar = Path(str(destination) + ".sha256")
    destination.write_text("old report", encoding="utf-8")
    sidecar.write_text("old checksum", encoding="utf-8")

    async def fake_scan(entries, _config, **_kwargs):
        return _complete_scan_report(entries)

    monkeypatch.setattr(cli, "scan_entries", fake_scan)
    result = cli.main(
        [
            "--url",
            "https://example.test/health",
            "--json-output",
            str(destination),
            "--report-json",
            str(report_path),
            "--overwrite",
            "--quiet",
            "--no-banner",
        ]
    )

    assert result == 0
    assert json.loads(destination.read_text(encoding="utf-8"))[0]["status_code"] == 200
    checksum = sidecar.read_text(encoding="utf-8")
    assert hashlib.sha256(destination.read_bytes()).hexdigest() in checksum
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["metadata"]["complete"] is True
    assert report["metadata"]["interrupted"] is False
    assert report["schema_version"] == 1


def test_duration_limited_run_marks_metadata_markdown_and_html_incomplete(
    monkeypatch, tmp_path, capsys
) -> None:
    report_path = tmp_path / "partial.json"
    markdown_path = tmp_path / "partial.md"
    html_path = tmp_path / "partial.html"

    async def fake_scan(entries, _config, **_kwargs):
        result = _complete_scan_report(entries).results[0]
        return ScanReport(
            results=[result],
            valid_count=2,
            completed_count=1,
            duplicates_found=0,
            duplicates_skipped=0,
            elapsed_seconds=1.0,
            duration_exceeded=True,
            started_at=datetime(2026, 11, 29, tzinfo=timezone.utc),
            finished_at=datetime(2026, 11, 29, 0, 0, 1, tzinfo=timezone.utc),
        )

    monkeypatch.setattr(cli, "scan_entries", fake_scan)
    result = cli.main(
        [
            "--url",
            "https://example.test/",
            "--max-duration",
            "1",
            "--report-json",
            str(report_path),
            "--markdown-output",
            str(markdown_path),
            "--html-report",
            str(html_path),
            "--quiet",
            "--no-banner",
        ]
    )

    assert result == 124
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["metadata"]["complete"] is False
    assert report["metadata"]["duration_exceeded"] is True
    assert "Incomplete run" in markdown_path.read_text(encoding="utf-8")
    html = html_path.read_text(encoding="utf-8")
    assert "Completion: incomplete" in html
    assert "maximum duration reached" in html
    capsys.readouterr()


def test_existing_checksum_sidecar_also_requires_overwrite(monkeypatch, tmp_path, capsys) -> None:
    destination = tmp_path / "result.json"
    sidecar = Path(str(destination) + ".sha256")
    sidecar.write_text("preserve this checksum", encoding="utf-8")

    def fail_if_scanned(*_args, **_kwargs):
        raise AssertionError("overwrite refusal must happen before any network request")

    monkeypatch.setattr(cli, "scan_entries", fail_if_scanned)
    result = cli.main(
        ["--url", "https://example.test/", "--json-output", str(destination), "--no-banner"]
    )

    assert result == 2
    assert "already exists" in capsys.readouterr().err
    assert not destination.exists()
    assert sidecar.read_text(encoding="utf-8") == "preserve this checksum"


def test_input_whitespace_and_common_mistakes_are_line_numbered(tmp_path, capsys) -> None:
    source = tmp_path / "quality.txt"
    source.write_text(
        "  https://example.test/health  \nwww.example.test/health\n", encoding="utf-8"
    )

    result = cli.main(["--input", str(source), "--check-input", "--no-banner"])
    output = capsys.readouterr().out

    assert result == 1
    assert "INVALID line 1" in output
    assert "leading or trailing whitespace" in output
    assert "INVALID line 2" in output
    assert "absolute http:// or https:// URL" in output
    assert "  https://example.test/health  " in output


def test_many_distinct_hosts_warn_before_any_scan(tmp_path, capsys) -> None:
    source = tmp_path / "many-hosts.txt"
    source.write_text(
        "".join(f"https://host-{index}.example/\n" for index in range(100)), encoding="utf-8"
    )

    result = cli.main(["--input", str(source), "--check-input", "--no-banner"])

    assert result == 0
    assert "100 distinct hosts" in capsys.readouterr().err


def test_max_urls_caps_preview_and_reports_truncation(tmp_path, capsys) -> None:
    source = tmp_path / "many.txt"
    source.write_text(
        "https://one.example/\nhttps://two.example/\nnot-a-url\n",
        encoding="utf-8",
    )

    result = cli.main(["--input", str(source), "--check-input", "--max-urls", "2", "--no-banner"])

    output = capsys.readouterr().out
    assert result == 0
    assert "valid=2, invalid=0" in output
    assert "truncated=1" in output
    assert "not-a-url" not in output


def test_compact_summary_marks_interrupted_runs_incomplete(capsys) -> None:
    report = ScanReport(
        results=[None],
        valid_count=1,
        completed_count=0,
        duplicates_found=0,
        duplicates_skipped=0,
        elapsed_seconds=0.1,
        interrupted=True,
    )
    cli._print_summary(
        report,
        [],
        {
            "http_responses": 0,
            "other_errors": 0,
            "invalid_urls": 0,
            "unexpected_count": 0,
            "p95_ms": None,
        },
        metadata={"run_id": "partial-run", "complete": False},
        compact=True,
    )
    assert "INCOMPLETE" in capsys.readouterr().out


def test_optional_hindi_terminal_messages_do_not_change_report_field_names(capsys) -> None:
    terminal = cli.Terminal(locale="hi")
    terminal.print_banner(no_banner=True)
    terminal.print_warning("local warning")

    captured = capsys.readouterr()
    assert "केवल उन्हीं URL" in captured.out
    assert "चेतावनी:" in captured.err
    assert "status_code" not in captured.out + captured.err


def test_terminal_dashboard_uses_carriage_return_and_plain_text_fallback(monkeypatch) -> None:
    class TtyBuffer(StringIO):
        def isatty(self) -> bool:
            return True

    output = TtyBuffer()
    monkeypatch.setattr(cli.sys, "stdout", output)
    terminal = cli.Terminal()
    assert terminal.interactive
    terminal.print_dashboard(
        ProgressSnapshot(
            event="request_started",
            completed=1,
            total=4,
            active_requests=2,
            status_counts={200: 1},
            error_count=0,
            requests_per_second=3.5,
            elapsed_seconds=1.2,
        )
    )
    assert output.getvalue().startswith("\\rScan 1/4") is False
    assert output.getvalue().startswith("\rScan 1/4")
    assert "active 2" in output.getvalue()
    assert "HTTP {200:1}" in output.getvalue()

    plain_terminal = cli.Terminal(plain_text=True)
    assert not plain_terminal.interactive
    assert not plain_terminal.stdout_color


def test_report_pruning_requires_cli_confirmation_and_preserves_checkpoints(
    tmp_path, capsys
) -> None:
    old_time = 1_600_000_000
    old_report = tmp_path / "old.json"
    old_report.write_text("{}", encoding="utf-8")
    old_checksum = Path(str(old_report) + ".sha256")
    old_checksum.write_text("deadbeef  old.json\\n", encoding="utf-8")
    old_checkpoint = tmp_path / "old.checkpoint.json"
    old_checkpoint.write_text("{}", encoding="utf-8")
    recent_report = tmp_path / "recent.html"
    recent_report.write_text("report", encoding="utf-8")
    for path in (old_report, old_checksum, old_checkpoint):
        os.utime(path, (old_time, old_time))

    with pytest.raises(SystemExit) as error:
        cli.main(["--prune-reports", str(tmp_path), "--retention-days", "30"])
    assert error.value.code == 2
    assert old_report.exists()
    capsys.readouterr()

    result = cli.main(
        [
            "--prune-reports",
            str(tmp_path),
            "--retention-days",
            "30",
            "--confirm-prune",
        ]
    )

    assert result == 0
    assert not old_report.exists()
    assert not old_checksum.exists()
    assert old_checkpoint.exists()
    assert recent_report.exists()
    assert "removed 1 old report file(s)" in capsys.readouterr().out


def test_insufficient_disk_space_is_reported_as_actionable_output_error(
    monkeypatch, capsys, tmp_path
) -> None:
    args = build_parser().parse_args(
        ["--url", "https://example.test/", "--json-output", str(tmp_path / "scan.json")]
    )

    def no_space(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(cli, "write_json", no_space)
    failed = cli._write_outputs(args, [], {}, {}, cli.Terminal())

    assert failed
    assert "insufficient disk space or quota while writing JSON;" in capsys.readouterr().err


def test_dry_run_does_not_echo_sensitive_request_header(monkeypatch, capsys) -> None:
    def fail_if_scanned(*_args, **_kwargs):
        raise AssertionError("--dry-run must not call the scanner")

    monkeypatch.setattr(cli, "scan_entries", fail_if_scanned)
    result = cli.main(
        [
            "--url",
            "https://example.com/private-value",
            "--dry-run",
            "--no-banner",
            "--header",
            "Authorization: private-value",
            "--log-level",
            "off",
        ]
    )

    captured = capsys.readouterr()
    assert result == 0
    assert "Custom request headers: 1 (values hidden)" in captured.out
    assert "private-value" not in captured.out
