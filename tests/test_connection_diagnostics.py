import asyncio
import socket
from urllib.parse import urlsplit

import pytest
from aiohttp import web

from http_status_mapper.models import InputEntry, ScanConfig
from http_status_mapper.scanner import scan_entries


def _entry(url: str) -> InputEntry:
    return InputEntry(
        index=0,
        line_number=1,
        original_url=url,
        request_url=url,
        host=urlsplit(url).hostname,
    )


@pytest.mark.asyncio
async def test_connection_refusal_is_categorized_separately() -> None:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    report = await scan_entries(
        [_entry(f"http://127.0.0.1:{port}/")],
        ScanConfig(requests_per_second=0, per_host_requests_per_second=0, retries=0),
    )

    result = report.results[0]
    assert result is not None
    assert result.error_type == "connection_error"


@pytest.mark.asyncio
async def test_repeated_connection_failures_stop_only_the_affected_host() -> None:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    url = f"http://127.0.0.1:{port}/"
    entries = [
        InputEntry(
            index=index, line_number=index + 1, original_url=url, request_url=url, host="127.0.0.1"
        )
        for index in range(2)
    ]

    report = await scan_entries(
        entries,
        ScanConfig(
            concurrency=1,
            per_host_concurrency=1,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
            connection_failure_threshold=1,
            connection_failure_action="stop",
        ),
    )

    first, second = report.results
    assert first is not None and first.error_type == "connection_error"
    assert second is not None and second.error_type == "host_stopped"
    assert "stopped after repeated connection failures" in (second.error or "")


@pytest.mark.asyncio
async def test_repeated_connection_failures_pause_host_before_next_url() -> None:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    url = f"http://127.0.0.1:{port}/"
    entries = [
        InputEntry(
            index=index, line_number=index + 1, original_url=url, request_url=url, host="127.0.0.1"
        )
        for index in range(2)
    ]
    started = asyncio.get_running_loop().time()

    report = await scan_entries(
        entries,
        ScanConfig(
            concurrency=1,
            per_host_concurrency=1,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
            connection_failure_threshold=1,
            connection_failure_action="pause",
            connection_failure_pause=0.03,
        ),
    )

    assert all(
        result is not None and result.error_type == "connection_error" for result in report.results
    )
    assert asyncio.get_running_loop().time() - started >= 0.025


@pytest.mark.asyncio
async def test_dns_failure_is_classified_with_a_local_resolver_fixture(monkeypatch) -> None:
    original_getaddrinfo = socket.getaddrinfo

    def fail_for_test_name(host, *args, **kwargs):
        if host == "dns-test.invalid":
            raise socket.gaierror(socket.EAI_NONAME, "fixture DNS failure")
        return original_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fail_for_test_name)
    report = await scan_entries(
        [_entry("http://dns-test.invalid/")],
        ScanConfig(requests_per_second=0, per_host_requests_per_second=0, retries=0),
    )

    result = report.results[0]
    assert result is not None
    assert result.error_type == "dns_error"


@pytest.mark.asyncio
async def test_response_header_limit_is_applied(aiohttp_server) -> None:
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        return web.Response(
            status=200,
            headers={"Set-Cookie": "session=private-cookie; " + "x" * 512},
        )

    app.router.add_get("/", response)
    server = await aiohttp_server(app)

    report = await scan_entries(
        [_entry(str(server.make_url("/")))],
        ScanConfig(
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
            max_header_size=128,
        ),
    )

    result = report.results[0]
    assert result is not None
    assert result.error_type == "connection_error"
    assert "response header line or field exceeded" in (result.error or "")
    assert "private-cookie" not in (result.error or "")
    assert "x" * 50 not in (result.error or "")
