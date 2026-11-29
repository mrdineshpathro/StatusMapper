import asyncio
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from urllib.parse import urlsplit

import pytest
from aiohttp import web

from http_status_mapper.models import InputEntry, ScanConfig
from http_status_mapper.scanner import HostState, _backoff_delay, _retry_after_seconds, scan_entries


@pytest.fixture
async def mock_server(aiohttp_server):
    state = {"retry_count": 0, "throttle_count": 0, "custom_header": None}
    app = web.Application()

    async def ok(_request: web.Request) -> web.Response:
        return web.Response(status=200, text="body is intentionally ignored")

    async def missing(_request: web.Request) -> web.Response:
        return web.Response(status=404, text="not found")

    async def redirect(_request: web.Request) -> web.Response:
        raise web.HTTPFound(location="/ok")

    async def loop_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPFound(location="/loop")

    async def invalid_redirect(_request: web.Request) -> web.Response:
        return web.Response(
            status=302,
            headers={"Location": "https://user:secret@example.test/?access_token=private"},
        )

    async def slow(_request: web.Request) -> web.Response:
        await asyncio.sleep(0.2)
        return web.Response(status=200)

    async def retry(_request: web.Request) -> web.Response:
        state["retry_count"] += 1
        if state["retry_count"] == 1:
            return web.Response(status=503, headers={"Retry-After": "0"})
        return web.Response(status=200)

    async def throttle(_request: web.Request) -> web.Response:
        state["throttle_count"] += 1
        return web.Response(status=429)

    async def echo_header(request: web.Request) -> web.Response:
        state["custom_header"] = request.headers.get("X-Scan-Tag")
        return web.Response(
            body=b"ok",
            headers={
                "Content-Type": "application/status-map",
                "Server": state["custom_header"] or "mock-server",
            },
        )

    app.router.add_get("/ok", ok)
    app.router.add_get("/missing", missing)
    app.router.add_get("/redirect", redirect)
    app.router.add_get("/loop", loop_redirect)
    app.router.add_get("/invalid-redirect", invalid_redirect)
    app.router.add_get("/slow", slow)
    app.router.add_get("/retry", retry)
    app.router.add_get("/throttle", throttle)
    app.router.add_get("/echo-header", echo_header)
    server = await aiohttp_server(app)
    return server, state


def _entry(url: str, *, index: int = 0, line: int = 1) -> InputEntry:
    return InputEntry(
        index=index,
        line_number=line,
        original_url=url,
        request_url=url,
        host=urlsplit(url).hostname,
    )


def _config(**changes) -> ScanConfig:
    values = {
        "concurrency": 3,
        "per_host_concurrency": 2,
        "requests_per_second": 0,
        "per_host_requests_per_second": 0,
        "timeout": 1.0,
        "retries": 0,
    }
    values.update(changes)
    return ScanConfig(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"retries": 101},
        {"retries": 1.5},
        {"backoff": 86401.0},
        {"max_backoff": 86401.0},
    ],
)
def test_scan_config_enforces_retry_and_delay_caps(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ScanConfig(**overrides)


def test_retry_after_supports_delta_seconds_and_http_dates() -> None:
    future = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=60), usegmt=True)
    config = _config(backoff=1.0, max_backoff=10.0)

    assert _retry_after_seconds("7.5") == 7.5
    assert _retry_after_seconds("-2") == 0.0
    assert _retry_after_seconds("invalid") is None
    parsed_date = _retry_after_seconds(future)
    assert parsed_date is not None and 50.0 <= parsed_date <= 60.0
    assert _backoff_delay(config, 1, parsed_date) == 10.0


@pytest.mark.asyncio
async def test_successful_http_response_is_recorded(mock_server) -> None:
    server, _ = mock_server
    url = str(server.make_url("/ok"))

    report = await scan_entries([_entry(url)], _config())

    result = report.results[0]
    assert result is not None
    assert result.status_code == 200
    assert result.error_type is None
    assert result.error is None
    assert result.final_url == url
    assert result.redirect_count == 0
    assert result.response_time_ms is not None and result.response_time_ms >= 0
    assert report.completed_count == 1


@pytest.mark.asyncio
async def test_redirect_records_final_url_and_count(mock_server) -> None:
    server, _ = mock_server
    original_url = str(server.make_url("/redirect"))

    report = await scan_entries(
        [_entry(original_url)], _config(record_headers=("location", "content-type"))
    )

    result = report.results[0]
    assert result is not None
    assert result.status_code == 200
    assert result.redirect_count == 1
    assert result.final_url == str(server.make_url("/ok"))
    assert result.response_headers["location"] == "/ok"
    assert result.response_headers["content-type"].startswith("text/plain")


@pytest.mark.asyncio
async def test_redirects_can_be_disabled_and_depth_is_limited(mock_server) -> None:
    server, _ = mock_server
    redirect_url = str(server.make_url("/redirect"))
    loop_url = str(server.make_url("/loop"))

    first_response = await scan_entries(
        [_entry(redirect_url)],
        _config(follow_redirects=False),
    )
    loop_response = await scan_entries(
        [_entry(loop_url)],
        _config(max_redirects=2),
    )

    first_result = first_response.results[0]
    loop_result = loop_response.results[0]
    assert first_result is not None
    assert first_result.status_code == 302
    assert first_result.redirect_count == 0
    assert first_result.error_type is None
    assert loop_result is not None
    assert loop_result.status_code == 302
    assert loop_result.error_type == "redirect_error"
    assert loop_result.redirect_count == 0
    assert "loop" in loop_result.error


@pytest.mark.asyncio
async def test_invalid_redirect_preserves_http_status_and_redacts_location(mock_server) -> None:
    server, _ = mock_server
    url = str(server.make_url("/invalid-redirect"))

    report = await scan_entries(
        [_entry(url)],
        _config(record_headers=("location",)),
    )

    result = report.results[0]
    assert result is not None
    assert result.status_code == 302
    assert result.error_type == "redirect_error"
    assert "credentials embedded" in (result.error or "")
    assert "secret" not in repr(result)
    assert result.response_headers["location"].startswith("https://[REDACTED]@")
    assert "%5BREDACTED%5D" in result.response_headers["location"]


@pytest.mark.asyncio
async def test_timeout_is_distinct_from_http_response(mock_server) -> None:
    server, _ = mock_server
    url = str(server.make_url("/slow"))

    report = await scan_entries([_entry(url)], _config(timeout=0.02))

    result = report.results[0]
    assert result is not None
    assert result.status_code is None
    assert result.error_type == "timeout"
    assert "timed out" in result.error
    assert result.response_time_ms is not None


@pytest.mark.asyncio
async def test_http_404_is_an_http_result_not_a_network_error(mock_server) -> None:
    server, _ = mock_server
    url = str(server.make_url("/missing"))

    report = await scan_entries([_entry(url)], _config())

    result = report.results[0]
    assert result is not None
    assert result.status_code == 404
    assert result.error_type is None
    assert result.error is None


@pytest.mark.asyncio
async def test_optional_http_status_retry_and_retry_after(mock_server) -> None:
    server, state = mock_server
    url = str(server.make_url("/retry"))

    report = await scan_entries(
        [_entry(url)],
        _config(retries=1, retry_http_errors=True, backoff=0),
    )

    result = report.results[0]
    assert result is not None
    assert result.status_code == 200
    assert result.error_type is None
    assert state["retry_count"] == 2


@pytest.mark.asyncio
async def test_request_headers_and_selected_response_headers(mock_server) -> None:
    server, state = mock_server
    url = str(server.make_url("/echo-header"))

    report = await scan_entries(
        [_entry(url)],
        _config(
            headers=(("X-Scan-Tag", "test-value"),),
            record_headers=("content-type", "content-length", "server"),
        ),
    )

    result = report.results[0]
    assert result is not None
    assert result.status_code == 200
    assert state["custom_header"] == "test-value"
    assert result.response_headers["content-type"] == "application/status-map"
    assert "content-length" in result.response_headers
    assert result.response_headers["server"] == "[REDACTED]"
    assert "test-value" not in repr(result)


@pytest.mark.asyncio
async def test_global_rate_limiter_spaces_request_starts(aiohttp_server) -> None:
    request_times: list[float] = []
    app = web.Application()

    async def record(_request: web.Request) -> web.Response:
        request_times.append(asyncio.get_running_loop().time())
        return web.Response(status=200)

    app.router.add_get("/record", record)
    server = await aiohttp_server(app)
    url = str(server.make_url("/record"))
    entries = [_entry(url, index=index, line=index + 1) for index in range(3)]

    report = await scan_entries(
        entries,
        _config(
            concurrency=3,
            per_host_concurrency=3,
            requests_per_second=10.0,
            per_host_requests_per_second=0,
        ),
    )

    assert report.completed_count == 3
    assert len(request_times) == 3
    assert request_times[-1] - request_times[0] >= 0.15


@pytest.mark.asyncio
async def test_per_host_concurrency_is_bounded(aiohttp_server) -> None:
    state = {"active": 0, "maximum": 0, "requests": 0}
    app = web.Application()

    async def track(_request: web.Request) -> web.Response:
        state["active"] += 1
        state["requests"] += 1
        state["maximum"] = max(state["maximum"], state["active"])
        await asyncio.sleep(0.03)
        state["active"] -= 1
        return web.Response(status=200)

    app.router.add_get("/track", track)
    server = await aiohttp_server(app)
    url = str(server.make_url("/track"))
    entries = [_entry(url, index=index, line=index + 1) for index in range(6)]

    report = await scan_entries(
        entries,
        _config(concurrency=6, per_host_concurrency=2),
    )

    assert report.completed_count == 6
    assert state["requests"] == 6
    assert 1 <= state["maximum"] <= 2


@pytest.mark.asyncio
async def test_repeated_429_can_stop_future_requests_to_host(mock_server) -> None:
    server, state = mock_server
    url = str(server.make_url("/throttle"))
    entries = [_entry(url, index=index, line=index + 1) for index in range(3)]

    report = await scan_entries(
        entries,
        _config(concurrency=3, per_host_concurrency=1, rate_limit_action="stop", throttle_after=2),
    )

    assert state["throttle_count"] == 2
    assert report.results[0].status_code == 429
    assert report.results[1].status_code == 429
    assert report.results[2].error_type == "host_stopped"


@pytest.mark.asyncio
async def test_adaptive_throttle_reduces_or_stops_per_host_rate() -> None:
    config = _config(per_host_requests_per_second=4.0, throttle_after=2)
    state = HostState.create(config)

    state.observe_status(429, config)
    state.observe_status(503, config)

    assert state.requests_per_second == 2.0
    assert not state.stopped

    unpaced = _config(per_host_requests_per_second=0, throttle_after=1)
    unpaced_state = HostState.create(unpaced)
    unpaced_state.observe_status(429, unpaced)
    assert unpaced_state.stopped


@pytest.mark.asyncio
async def test_max_duration_returns_partial_results(mock_server) -> None:
    server, _ = mock_server
    url = str(server.make_url("/slow"))
    entries = [_entry(url, index=index, line=index + 1) for index in range(3)]

    report = await scan_entries(
        entries,
        _config(concurrency=1, max_duration=0.03),
    )

    assert report.duration_exceeded
    assert report.completed_count < report.valid_count


@pytest.mark.asyncio
async def test_explicit_http_proxy_is_used_without_resolving_target(aiohttp_server) -> None:
    proxy_state: dict[str, str | None] = {"raw_path": None, "host": None}
    app = web.Application()

    async def proxy_handler(request: web.Request) -> web.Response:
        proxy_state["raw_path"] = request.raw_path
        proxy_state["host"] = request.headers.get("Host")
        return web.Response(status=202)

    app.router.add_route("*", "/{tail:.*}", proxy_handler)
    proxy_server = await aiohttp_server(app)
    proxy_url = str(proxy_server.make_url("/"))
    target_url = "http://target.example.test/health"

    report = await scan_entries(
        [_entry(target_url)],
        _config(proxy=proxy_url),
    )

    result = report.results[0]
    assert result is not None
    assert result.status_code == 202
    assert proxy_state["host"] == "target.example.test"
    assert proxy_state["raw_path"] == target_url


@pytest.mark.asyncio
async def test_invalid_input_is_returned_as_an_invalid_url_result() -> None:
    invalid = InputEntry(
        index=0,
        line_number=7,
        original_url="ftp://example.test/file",
        request_url="ftp://example.test/file",
        host=None,
        validation_error="URL scheme must be http or https",
    )

    report = await scan_entries([invalid], _config())

    result = report.results[0]
    assert result is not None
    assert report.valid_count == 0
    assert result.status_code is None
    assert result.error_type == "invalid_url"
    assert result.input_line == 7


@pytest.mark.asyncio
async def test_cancellation_returns_partial_completed_results(mock_server) -> None:
    server, _ = mock_server
    entries = [
        _entry(str(server.make_url("/ok")), index=0, line=1),
        _entry(str(server.make_url("/slow")), index=1, line=2),
    ]
    first_completed = asyncio.Event()

    def on_result(_result, completed: int, _total: int, _elapsed: float) -> None:
        if completed == 1:
            first_completed.set()

    task = asyncio.create_task(scan_entries(entries, _config(concurrency=1), on_result=on_result))
    await asyncio.wait_for(first_completed.wait(), timeout=1)
    task.cancel()
    report = await task

    assert report.interrupted
    assert report.completed_count == 1
    assert report.results[0] is not None
    assert report.results[0].status_code == 200
    assert report.results[1] is None
