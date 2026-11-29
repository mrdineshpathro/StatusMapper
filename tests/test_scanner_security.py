from urllib.parse import urlsplit

import pytest
from aiohttp import web

from http_status_mapper.models import InputEntry, ScanConfig
from http_status_mapper.scanner import scan_entries


@pytest.mark.asyncio
async def test_custom_headers_are_not_forwarded_across_redirect_origins(aiohttp_server) -> None:
    destination_state: dict[str, str | None] = {
        "authorization": None,
        "custom": None,
        "user-agent": None,
    }
    destination_app = web.Application()

    async def capture(request: web.Request) -> web.Response:
        destination_state["authorization"] = request.headers.get("Authorization")
        destination_state["custom"] = request.headers.get("X-Private-Tag")
        destination_state["user-agent"] = request.headers.get("User-Agent")
        return web.Response(status=200)

    destination_app.router.add_get("/capture", capture)
    destination = await aiohttp_server(destination_app)

    source_state: dict[str, str | None] = {
        "authorization": None,
        "custom": None,
        "user-agent": None,
    }
    source_app = web.Application()

    async def redirect(request: web.Request) -> web.Response:
        source_state["authorization"] = request.headers.get("Authorization")
        source_state["custom"] = request.headers.get("X-Private-Tag")
        source_state["user-agent"] = request.headers.get("User-Agent")
        raise web.HTTPFound(location=str(destination.make_url("/capture")))

    source_app.router.add_get("/redirect", redirect)
    source = await aiohttp_server(source_app)
    url = str(source.make_url("/redirect"))
    entry = InputEntry(
        index=0,
        line_number=1,
        original_url=url,
        request_url=url,
        host=urlsplit(url).hostname,
    )
    config = ScanConfig(
        requests_per_second=0,
        per_host_requests_per_second=0,
        retries=0,
        user_agent="private-user-agent",
        headers=(("Authorization", "Bearer never-forward"), ("X-Private-Tag", "private-value")),
    )

    report = await scan_entries([entry], config)

    result = report.results[0]
    assert result is not None and result.status_code == 200
    assert result.redirect_count == 1
    assert source_state == {
        "authorization": "Bearer never-forward",
        "custom": "private-value",
        "user-agent": "private-user-agent",
    }
    assert destination_state == {
        "authorization": None,
        "custom": None,
        "user-agent": "HTTP-Status-Mapper/1.2.0",
    }


@pytest.mark.asyncio
async def test_custom_request_secrets_are_redacted_from_result_urls(aiohttp_server) -> None:
    app = web.Application()

    async def respond(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app.router.add_get("/scan", respond)
    server = await aiohttp_server(app)
    url = str(server.make_url("/scan?debug=header-secret"))
    entry = InputEntry(
        index=0,
        line_number=1,
        original_url=url,
        request_url=url,
        host=urlsplit(url).hostname,
    )

    report = await scan_entries(
        [entry],
        ScanConfig(
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
            headers=(("X-Private-Token", "header-secret"),),
        ),
    )

    result = report.results[0]
    assert result is not None and result.status_code == 200
    assert "header-secret" not in result.original_url
    assert "header-secret" not in (result.final_url or "")
