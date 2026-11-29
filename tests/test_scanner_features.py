import asyncio
import socket
from urllib.parse import urlsplit

import pytest
from aiohttp import web

from http_status_mapper.input import batch_from_url
from http_status_mapper.models import InputEntry, ScanConfig
from http_status_mapper.scanner import scan_entries


def _entry(url: str, line: int = 1, index: int = 0) -> InputEntry:
    return InputEntry(
        index=index,
        line_number=line,
        original_url=url,
        request_url=url,
        host=urlsplit(url).hostname,
    )


@pytest.mark.asyncio
async def test_head_fallback_accept_and_http_version_are_recorded(aiohttp_server) -> None:
    state = {"methods": [], "accept": None}
    app = web.Application()

    async def handler(request: web.Request) -> web.Response:
        state["methods"].append(request.method)
        state["accept"] = request.headers.get("Accept")
        if request.method == "HEAD":
            return web.Response(status=405)
        return web.Response(status=204)

    app.router.add_route("*", "/resource", handler)
    server = await aiohttp_server(app)
    url = str(server.make_url("/resource"))

    report = await scan_entries(
        [_entry(url)],
        ScanConfig(
            method="HEAD",
            head_fallback=True,
            accept_header="application/health+json",
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
        ),
    )

    result = report.results[0]
    assert result is not None
    assert state["methods"] == ["HEAD", "GET"]
    assert state["accept"] == "application/health+json"
    assert result.status_code == 204
    assert result.request_method == "GET"
    assert result.http_version == "HTTP/1.1"


@pytest.mark.asyncio
async def test_scope_controls_reject_initial_urls_and_cross_scope_redirects(aiohttp_server) -> None:
    state = {"requests": 0}
    app = web.Application()

    async def redirect(_request: web.Request) -> web.Response:
        state["requests"] += 1
        raise web.HTTPFound(location="http://outside.example.test/secret")

    app.router.add_get("/redirect", redirect)
    server = await aiohttp_server(app)
    source_url = str(server.make_url("/redirect"))
    host = urlsplit(source_url).hostname

    rejected_initial = await scan_entries(
        [_entry("http://outside.example.test/")],
        ScanConfig(
            allow_hosts=(host or "",), requests_per_second=0, per_host_requests_per_second=0
        ),
    )
    rejected_redirect = await scan_entries(
        [_entry(source_url)],
        ScanConfig(
            allow_hosts=(host or "",), requests_per_second=0, per_host_requests_per_second=0
        ),
    )

    initial_result = rejected_initial.results[0]
    redirect_result = rejected_redirect.results[0]
    assert initial_result is not None and initial_result.error_type == "scope_error"
    assert initial_result.response_time_ms is None
    assert redirect_result is not None
    assert redirect_result.status_code == 302
    assert redirect_result.error_type == "redirect_error"
    assert "scope controls" in (redirect_result.error or "")
    assert state["requests"] == 1


@pytest.mark.asyncio
async def test_excluded_paths_are_not_requested_and_missing_location_is_warned(
    aiohttp_server,
) -> None:
    state = {"private_requests": 0}
    app = web.Application()

    async def private(_request: web.Request) -> web.Response:
        state["private_requests"] += 1
        return web.Response(status=200)

    async def missing_location(_request: web.Request) -> web.Response:
        return web.Response(status=301)

    app.router.add_get("/private/health", private)
    app.router.add_get("/missing-location", missing_location)
    server = await aiohttp_server(app)

    rejected = await scan_entries(
        [_entry(str(server.make_url("/private/health")))],
        ScanConfig(
            exclude_paths=("/private/*",), requests_per_second=0, per_host_requests_per_second=0
        ),
    )
    warning = await scan_entries(
        [_entry(str(server.make_url("/missing-location")))],
        ScanConfig(requests_per_second=0, per_host_requests_per_second=0),
    )

    rejected_result = rejected.results[0]
    warning_result = warning.results[0]
    assert rejected_result is not None and rejected_result.error_type == "scope_error"
    assert state["private_requests"] == 0
    assert warning_result is not None and warning_result.status_code == 301
    assert any("missing a Location" in item for item in warning_result.warnings)


@pytest.mark.asyncio
async def test_redirect_hops_capture_cross_host_loop_and_redacted_destinations(
    aiohttp_server,
) -> None:
    app = web.Application()

    async def cross_host(request: web.Request) -> web.Response:
        location = f"http://localhost:{request.url.port}/done"
        raise web.HTTPFound(location=location)

    async def done(_request: web.Request) -> web.Response:
        return web.Response(status=204)

    async def loop(_request: web.Request) -> web.Response:
        raise web.HTTPFound(location="/loop")

    async def secret(_request: web.Request) -> web.Response:
        raise web.HTTPFound(location="http://user:hop-secret@example.test/private")

    app.router.add_get("/cross", cross_host)
    app.router.add_get("/done", done)
    app.router.add_get("/loop", loop)
    app.router.add_get("/secret", secret)
    server = await aiohttp_server(app)
    base = str(server.make_url("/"))
    host = urlsplit(base).hostname or "127.0.0.1"
    allow_hosts = (host, "localhost")
    config = ScanConfig(
        allow_hosts=allow_hosts,
        record_redirect_hops=True,
        requests_per_second=0,
        per_host_requests_per_second=0,
        retries=0,
    )

    reports = await scan_entries(
        [
            _entry(f"{base}cross", line=1, index=0),
            _entry(f"{base}loop", line=2, index=1),
            _entry(f"{base}secret", line=3, index=2),
        ],
        config,
    )
    cross, loop_result, secret_result = reports.results

    assert cross is not None and cross.status_code == 204
    assert len(cross.redirect_hops) == 1
    assert cross.redirect_hops[0].status_code == 302
    assert cross.redirect_hops[0].cross_host is True
    assert "localhost" in (cross.redirect_hops[0].destination_url or "")
    assert any("cross-host redirect" in warning for warning in cross.warnings)
    assert loop_result is not None and loop_result.error_type == "redirect_error"
    assert loop_result.redirect_hops[-1].loop_detected is True
    assert any("redirect loop" in warning for warning in loop_result.warnings)
    assert secret_result is not None and secret_result.error_type == "redirect_error"
    assert secret_result.redirect_hops[0].destination_url is not None
    assert "hop-secret" not in secret_result.redirect_hops[0].destination_url
    assert "[REDACTED]@example.test" in secret_result.redirect_hops[0].destination_url


@pytest.mark.asyncio
async def test_expected_status_policy_marks_results(aiohttp_server) -> None:
    app = web.Application()

    async def ok(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    async def missing(_request: web.Request) -> web.Response:
        return web.Response(status=404)

    app.router.add_get("/ok", ok)
    app.router.add_get("/missing", missing)
    server = await aiohttp_server(app)
    urls = [str(server.make_url("/ok")), str(server.make_url("/missing"))]
    entries = [
        InputEntry(
            index=index, line_number=index + 1, original_url=url, request_url=url, host="127.0.0.1"
        )
        for index, url in enumerate(urls)
    ]

    report = await scan_entries(
        entries,
        ScanConfig(
            expected_statuses=("200-299",),
            requests_per_second=0,
            per_host_requests_per_second=0,
        ),
    )

    assert [result.expected for result in report.results] == [True, False]


@pytest.mark.asyncio
async def test_optional_result_fields_can_be_suppressed(aiohttp_server) -> None:
    state = {"requests": 0}
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        state["requests"] += 1
        return web.Response(status=200, headers={"Content-Type": "text/plain"})

    app.router.add_get("/resource", response)
    server = await aiohttp_server(app)
    batch = batch_from_url(
        f"{server.make_url('/resource')}#section",
        normalize_hostnames=True,
        strip_fragments=True,
    )
    result_report = await scan_entries(
        batch.entries,
        ScanConfig(
            record_headers=("content-type",),
            omit_fields=(
                "final-url",
                "normalized-url",
                "response-headers",
                "http-version",
                "warnings",
                "certificate",
            ),
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
        ),
    )

    result = result_report.results[0]
    assert result is not None and result.status_code == 200
    assert state["requests"] == 1
    assert result.final_url is None
    assert result.normalized_url is None
    assert result.response_headers == {}
    assert result.http_version is None
    assert result.warnings == []
    assert result.certificate_expires_at is None
    assert result.certificate_days_remaining is None


@pytest.mark.asyncio
async def test_dashboard_snapshots_track_active_requests_and_rates(aiohttp_server) -> None:
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app.router.add_get("/slow", response)
    server = await aiohttp_server(app)
    url = str(server.make_url("/slow"))
    snapshots = []

    report = await scan_entries(
        [_entry(url)],
        ScanConfig(requests_per_second=0, per_host_requests_per_second=0, retries=0),
        on_progress=snapshots.append,
    )

    assert report.completed_count == 1
    assert any(snapshot.active_requests == 1 for snapshot in snapshots)
    assert any(snapshot.requests_per_second > 0 for snapshot in snapshots)
    assert snapshots[-1].completed == 1
    assert snapshots[-1].active_requests == 0
    assert snapshots[-1].queued_requests == 0
    assert snapshots[-1].active_urls == 0
    assert snapshots[-1].failed_requests == 0


@pytest.mark.asyncio
async def test_optional_request_timings_report_measured_spans_and_unavailable_tls(
    aiohttp_server,
) -> None:
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app.router.add_get("/timed", response)
    server = await aiohttp_server(app)
    report = await scan_entries(
        [_entry(str(server.make_url("/timed")))],
        ScanConfig(
            record_timings=True,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
        ),
    )
    result = report.results[0]
    assert result is not None and result.status_code == 200
    assert result.time_to_first_byte_ms is not None
    assert result.time_to_first_byte_ms >= 0
    assert result.tls_time_ms is None
    for value in (result.dns_time_ms, result.connection_time_ms):
        assert value is None or value >= 0


@pytest.mark.asyncio
async def test_progress_reports_queue_active_failure_and_eta_counts(aiohttp_server) -> None:
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        await asyncio.sleep(0.01)
        return web.Response(status=200)

    app.router.add_get("/slow", response)
    server = await aiohttp_server(app)
    base = str(server.make_url("/slow"))
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()
    entries = [_entry(base, line=index + 1, index=index) for index in range(4)]
    entries.append(_entry(f"http://127.0.0.1:{closed_port}/", line=5, index=4))
    snapshots = []

    report = await scan_entries(
        entries,
        ScanConfig(
            concurrency=1,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
            connection_failure_threshold=100,
        ),
        on_progress=snapshots.append,
    )

    assert report.completed_count == 5
    assert any(snapshot.queued_requests > 0 for snapshot in snapshots)
    assert any(
        snapshot.active_urls == 1 and snapshot.active_requests == 1 for snapshot in snapshots
    )
    assert any(snapshot.eta_seconds is not None for snapshot in snapshots)
    assert snapshots[-1].queued_requests == 0
    assert snapshots[-1].active_urls == 0
    assert snapshots[-1].failed_requests == 1


@pytest.mark.asyncio
async def test_optional_pause_counts_redirect_hops(aiohttp_server) -> None:
    app = web.Application()
    request_count = 0

    async def redirect(_request: web.Request) -> web.Response:
        nonlocal request_count
        request_count += 1
        raise web.HTTPFound(location="/done")

    async def done(_request: web.Request) -> web.Response:
        nonlocal request_count
        request_count += 1
        return web.Response(status=200)

    app.router.add_get("/start", redirect)
    app.router.add_get("/done", done)
    server = await aiohttp_server(app)
    started = asyncio.get_running_loop().time()
    report = await scan_entries(
        [_entry(str(server.make_url("/start")))],
        ScanConfig(
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
            pause_every=1,
            pause_seconds=0.03,
        ),
    )

    result = report.results[0]
    assert result is not None and result.status_code == 200
    assert result.redirect_count == 1
    assert request_count == 2
    assert asyncio.get_running_loop().time() - started >= 0.025
