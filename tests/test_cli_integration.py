import asyncio
import csv
import json
import os
import signal
import sys
from pathlib import Path

import pytest
from aiohttp import web


@pytest.mark.asyncio
async def test_cli_scans_local_mock_exports_full_results_and_resumes(
    aiohttp_server, tmp_path: Path
) -> None:
    state = {"requests": 0}
    app = web.Application()

    async def ok(_request: web.Request) -> web.Response:
        state["requests"] += 1
        return web.Response(status=200, headers={"Content-Type": "text/plain"}, text="not saved")

    async def missing(_request: web.Request) -> web.Response:
        state["requests"] += 1
        return web.Response(status=404)

    async def redirect(_request: web.Request) -> web.Response:
        state["requests"] += 1
        raise web.HTTPFound(location="/ok")

    app.router.add_get("/ok", ok)
    app.router.add_get("/missing", missing)
    app.router.add_get("/redirect", redirect)
    server = await aiohttp_server(app)

    input_path = tmp_path / "urls.txt"
    input_path.write_text(
        f"{server.make_url('/ok')}\n"
        f"{server.make_url('/missing')}\n"
        f"{server.make_url('/redirect')}\n"
        "not-a-url\n",
        encoding="utf-8",
    )
    checkpoint_path = tmp_path / "scan.checkpoint.json"
    csv_path = tmp_path / "results.csv"
    json_path = tmp_path / "results.json"
    html_path = tmp_path / "report.html"
    repository = Path(__file__).resolve().parents[1]

    base_args = [
        sys.executable,
        "-m",
        "http_status_mapper",
        "--input",
        str(input_path),
        "--requests-per-second",
        "0",
        "--per-host-requests-per-second",
        "0",
        "--retries",
        "0",
        "--checkpoint",
        str(checkpoint_path),
        "--checkpoint-every",
        "1",
        "--record-header",
        "content-type",
        "--status-class",
        "2xx",
        "--no-banner",
    ]
    env = os.environ.copy()
    process = await asyncio.create_subprocess_exec(
        *base_args,
        "--csv-output",
        str(csv_path),
        "--json-output",
        str(json_path),
        "--html-report",
        str(html_path),
        cwd=repository,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10)

    assert process.returncode == 1  # one intentionally invalid input URL
    output = (stdout + stderr).decode("utf-8")
    assert "Scan only URLs you own or have explicit permission to test." in output
    assert "Display filters/sorting affect terminal rows only" in output
    assert "[1/2] HTTP 200" in output
    assert "HTTP 404" not in output
    assert state["requests"] == 4  # redirect hop included
    with csv_path.open(encoding="utf-8", newline="") as handle:
        csv_rows = list(csv.DictReader(handle))
    json_rows = json.loads(json_path.read_text(encoding="utf-8"))
    html = html_path.read_text(encoding="utf-8")
    assert len(csv_rows) == len(json_rows) == 4  # terminal filter does not affect exports
    assert json_rows[2]["redirect_count"] == 1
    assert json_rows[0]["response_headers"]["content-type"].startswith("text/plain")
    assert "not saved" not in html  # response bodies are never read or reported
    assert "Final URL (redacted)" in html
    assert checkpoint_path.exists()
    for report_path in (csv_path, json_path, html_path):
        assert Path(str(report_path) + ".sha256").exists()

    resumed_csv = tmp_path / "resumed.csv"
    resume_process = await asyncio.create_subprocess_exec(
        *base_args,
        "--resume",
        "--quiet",
        "--csv-output",
        str(resumed_csv),
        cwd=repository,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    resumed_stdout, resumed_stderr = await asyncio.wait_for(
        resume_process.communicate(), timeout=10
    )

    assert resume_process.returncode == 1
    assert state["requests"] == 4  # all valid requests were restored from checkpoint
    assert b"HTTP STATUS MAPPER" not in resumed_stdout
    assert b"permission to test" in resumed_stdout
    assert len(list(csv.DictReader(resumed_csv.open(encoding="utf-8", newline="")))) == 4
    assert b"request settings do not match" not in resumed_stderr


@pytest.mark.asyncio
async def test_cli_jsonl_metadata_policy_comparison_and_checksums(
    aiohttp_server, tmp_path: Path
) -> None:
    app = web.Application()

    async def ok(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    async def missing(_request: web.Request) -> web.Response:
        return web.Response(status=404)

    app.router.add_get("/ok", ok)
    app.router.add_get("/missing", missing)
    server = await aiohttp_server(app)
    input_path = tmp_path / "input.txt"
    urls = [str(server.make_url("/ok")), str(server.make_url("/missing"))]
    input_path.write_text("\n".join(urls) + "\n", encoding="utf-8")
    old_report = tmp_path / "old.json"
    old_report.write_text(
        json.dumps(
            [
                {"original_url": urls[0], "status_code": 503, "error_type": None},
                {"original_url": urls[1], "status_code": 404, "error_type": None},
                {
                    "original_url": str(server.make_url("/removed")),
                    "status_code": 200,
                    "error_type": None,
                },
            ]
        ),
        encoding="utf-8",
    )
    jsonl_path = tmp_path / "scan_token=VERY-SECRET-CHECKSUM-PATH.jsonl"
    report_path = tmp_path / "scan-report.json"
    comparison_json = tmp_path / "comparison.json"
    comparison_csv = tmp_path / "comparison.csv"
    repository = Path(__file__).resolve().parents[1]
    command = [
        sys.executable,
        "-m",
        "http_status_mapper",
        "--input",
        str(input_path),
        "--requests-per-second",
        "0",
        "--per-host-requests-per-second",
        "0",
        "--retries",
        "0",
        "--jsonl-output",
        str(jsonl_path),
        "--report-json",
        str(report_path),
        "--compare",
        str(old_report),
        "--comparison-json",
        str(comparison_json),
        "--comparison-csv",
        str(comparison_csv),
        "--expect-status",
        "200-299",
        "--fail-on-unexpected",
        "--project-label",
        "CHG-123",
        "--quiet",
        "--no-banner",
    ]
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=repository,
        env=os.environ.copy(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10)

    assert process.returncode == 1  # 404 is unexpected under the configured policy
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["metadata"]["tool_version"] == "1.2.0"
    assert report["metadata"]["project_label"] == "CHG-123"
    assert report["metadata"]["started_at"].endswith("Z")
    assert [item["expected"] for item in report["results"]] == [True, False]
    jsonl_records = [
        json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [item["type"] for item in jsonl_records] == ["result", "result", "summary"]
    assert jsonl_records[-1]["metadata"]["run_id"] == report["metadata"]["run_id"]
    comparison = json.loads(comparison_json.read_text(encoding="utf-8"))
    assert comparison["summary"] == {
        "added": 0,
        "removed": 1,
        "status_changed": 1,
        "new_errors": 0,
        "recovered": 0,
    }
    assert Path(str(report_path) + ".sha256").exists()
    assert Path(str(jsonl_path) + ".sha256").exists()
    assert comparison_csv.exists()
    assert Path(str(comparison_json) + ".sha256").exists()
    assert Path(str(comparison_csv) + ".sha256").exists()
    assert b"status_changed" in stdout
    assert b"VERY-SECRET-CHECKSUM-PATH" not in stdout
    assert stderr == b""


@pytest.mark.asyncio
async def test_cli_sigint_checkpoints_completed_results_and_resume_skips_them(
    aiohttp_server, tmp_path: Path
) -> None:
    state = {"fast": 0, "slow": 0}
    release_slow = asyncio.Event()
    app = web.Application()

    async def fast(_request: web.Request) -> web.Response:
        state["fast"] += 1
        return web.Response(status=200)

    async def slow(_request: web.Request) -> web.Response:
        state["slow"] += 1
        if not release_slow.is_set():
            await release_slow.wait()
        return web.Response(status=200)

    app.router.add_get("/fast", fast)
    app.router.add_get("/slow", slow)
    server = await aiohttp_server(app)
    input_path = tmp_path / "interrupt-input.txt"
    input_path.write_text(
        f"{server.make_url('/fast')}\n{server.make_url('/slow')}\n", encoding="utf-8"
    )
    checkpoint_path = tmp_path / "interrupt.checkpoint.json"
    report_path = tmp_path / "interrupt-report.json"
    csv_path = tmp_path / "interrupt-results.csv"
    jsonl_path = tmp_path / "interrupt-results.jsonl"
    markdown_path = tmp_path / "interrupt-summary.md"
    repository = Path(__file__).resolve().parents[1]
    command = [
        sys.executable,
        "-m",
        "http_status_mapper",
        "--input",
        str(input_path),
        "--checkpoint",
        str(checkpoint_path),
        "--report-json",
        str(report_path),
        "--csv-output",
        str(csv_path),
        "--jsonl-output",
        str(jsonl_path),
        "--markdown-output",
        str(markdown_path),
        "--overwrite",
        "--checkpoint-every",
        "1",
        "--concurrency",
        "1",
        "--per-host-concurrency",
        "1",
        "--requests-per-second",
        "0",
        "--per-host-requests-per-second",
        "0",
        "--retries",
        "0",
        "--quiet",
        "--no-banner",
    ]
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=repository,
        env=os.environ.copy(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    deadline = asyncio.get_running_loop().time() + 8
    while asyncio.get_running_loop().time() < deadline:
        if checkpoint_path.exists():
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            if len(checkpoint["completed"]) == 1:
                break
        if process.returncode is not None:
            stdout, stderr = await process.communicate()
            pytest.fail(f"scan exited before checkpointing: {stdout!r} {stderr!r}")
        await asyncio.sleep(0.02)
    else:
        process.kill()
        await process.wait()
        pytest.fail("scan did not create its first checkpoint")

    process.send_signal(signal.SIGINT)
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=8)
    release_slow.set()

    assert process.returncode == 130
    interrupted_checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert len(interrupted_checkpoint["completed"]) == 1
    assert state["fast"] == 1
    assert b"Scan interrupted" in stdout
    partial_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert partial_report["metadata"]["complete"] is False
    assert partial_report["metadata"]["interrupted"] is True
    assert partial_report["metadata"]["completed_count"] == 1
    assert len(partial_report["results"]) == 1
    with csv_path.open(encoding="utf-8", newline="") as handle:
        assert len(list(csv.DictReader(handle))) == 1
    jsonl_records = [
        json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()
    ]
    assert len(jsonl_records) == 2
    assert jsonl_records[-1]["metadata"]["complete"] is False
    assert "Incomplete run" in markdown_path.read_text(encoding="utf-8")

    resumed = await asyncio.create_subprocess_exec(
        *command,
        "--resume",
        cwd=repository,
        env=os.environ.copy(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    resumed_stdout, resumed_stderr = await asyncio.wait_for(resumed.communicate(), timeout=8)

    assert resumed.returncode == 0, resumed_stderr.decode("utf-8", errors="replace")
    assert state["fast"] == 1
    assert state["slow"] == 2
    assert b"Requests completed: 2/2" in resumed_stdout
    resumed_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert resumed_report["metadata"]["complete"] is True
    assert resumed_report["metadata"]["interrupted"] is False
    assert len(resumed_report["results"]) == 2
    assert "Incomplete run" not in markdown_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_webhook_failure_keeps_completed_json_report(aiohttp_server, tmp_path: Path) -> None:
    state = {"scan_requests": 0, "webhook_requests": 0}
    app = web.Application()

    async def scan(_request: web.Request) -> web.Response:
        state["scan_requests"] += 1
        return web.Response(status=200)

    async def webhook(_request: web.Request) -> web.Response:
        state["webhook_requests"] += 1
        return web.Response(status=500)

    app.router.add_get("/scan", scan)
    app.router.add_post("/hook", webhook)
    server = await aiohttp_server(app)
    input_path = tmp_path / "webhook-input.txt"
    input_path.write_text(f"{server.make_url('/scan')}\n", encoding="utf-8")
    output_path = tmp_path / "webhook-scan.json"
    repository = Path(__file__).resolve().parents[1]
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "http_status_mapper",
        "--input",
        str(input_path),
        "--requests-per-second",
        "0",
        "--per-host-requests-per-second",
        "0",
        "--retries",
        "0",
        "--json-output",
        str(output_path),
        "--webhook",
        str(server.make_url("/hook")),
        "--quiet",
        "--no-banner",
        cwd=repository,
        env=os.environ.copy(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=8)

    assert process.returncode == 2
    assert state == {"scan_requests": 1, "webhook_requests": 1}
    assert json.loads(output_path.read_text(encoding="utf-8"))[0]["status_code"] == 200
    assert b"webhook returned HTTP 500" in stderr
    assert b"Webhook summary delivered" not in stdout
