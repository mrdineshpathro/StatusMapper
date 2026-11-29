import json

import pytest
from aiohttp import web

from http_status_mapper.notifications import send_webhook, webhook_payload


@pytest.mark.asyncio
async def test_webhook_sends_summary_only_without_urls_or_headers(aiohttp_server) -> None:
    received = {}
    app = web.Application()

    async def receive(request: web.Request) -> web.Response:
        received.update(await request.json())
        return web.Response(status=202)

    app.router.add_post("/hook", receive)
    server = await aiohttp_server(app)
    url = str(server.make_url("/hook"))
    summary = {
        "http_responses": 2,
        "status_counts": {200: 2},
        "host_groups": {"private.example": {"status_counts": {200: 2}}},
        "slowest": [{"original_url": "https://private.example/secret"}],
    }
    metadata = {
        "run_id": "run-123",
        "tool_version": "1.2.0",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:01Z",
        "project_label": "CHG-42",
    }

    delivered, error = await send_webhook(url, summary, metadata, timeout_seconds=1)

    assert delivered and error is None
    payload = webhook_payload(summary, metadata)
    assert received == json.loads(json.dumps(payload))
    encoded = json.dumps(received)
    assert "private.example" not in encoded
    assert "secret" not in encoded
