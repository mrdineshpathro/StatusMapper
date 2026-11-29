#!/usr/bin/env python3
"""Reproducible loopback-only smoke benchmark for the async scanner."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import platform
import sys
from pathlib import Path
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import aiohttp
from aiohttp import web

from http_status_mapper.input import batch_from_lines
from http_status_mapper.models import ScanConfig
from http_status_mapper.scanner import scan_entries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--urls", type=int, default=1000, help="number of local mock URLs")
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--per-host-concurrency", type=int, default=20)
    parser.add_argument("--requests-per-second", type=float, default=0.0)
    parser.add_argument("--per-host-requests-per-second", type=float, default=0.0)
    parser.add_argument(
        "--delay-ms", type=float, default=0.0, help="mock server delay per response"
    )
    return parser


async def benchmark(args: argparse.Namespace) -> dict[str, object]:
    state = {"requests": 0}
    app = web.Application()

    async def respond(_request: web.Request) -> web.Response:
        state["requests"] += 1
        if args.delay_ms:
            await asyncio.sleep(args.delay_ms / 1000.0)
        return web.Response(
            status=200, headers={"Content-Type": "text/plain"}, body=b"local fixture"
        )

    app.router.add_get("/resource/{index}", respond)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host="127.0.0.1", port=0)
    await site.start()
    assert site._server is not None and site._server.sockets
    port = site._server.sockets[0].getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"
    batch = batch_from_lines(
        (index + 1, f"{base_url}/resource/{index}") for index in range(args.urls)
    )
    config = ScanConfig(
        concurrency=args.concurrency,
        per_host_concurrency=args.per_host_concurrency,
        requests_per_second=args.requests_per_second,
        per_host_requests_per_second=args.per_host_requests_per_second,
        timeout=10.0,
        retries=0,
    )
    started = perf_counter()
    try:
        report = await scan_entries(batch.entries, config)
    finally:
        await runner.cleanup()
    elapsed = perf_counter() - started
    return {
        "benchmark": "loopback-only",
        "python": platform.python_version(),
        "aiohttp": aiohttp.__version__,
        "urls_requested": args.urls,
        "requests_received": state["requests"],
        "completed": report.completed_count,
        "http_responses": sum(
            result.status_code is not None for result in report.results if result
        ),
        "concurrency": args.concurrency,
        "per_host_concurrency": args.per_host_concurrency,
        "requests_per_second": args.requests_per_second,
        "per_host_requests_per_second": args.per_host_requests_per_second,
        "mock_delay_ms": args.delay_ms,
        "elapsed_seconds": round(elapsed, 4),
        "throughput_per_second": round(report.completed_count / elapsed, 2) if elapsed else None,
    }


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.urls < 1 or args.urls > 1_000_000:
        parser.error("--urls must be between 1 and 1000000")
    if not 1 <= args.concurrency <= 1000 or not 1 <= args.per_host_concurrency <= 1000:
        parser.error("concurrency values must be between 1 and 1000")
    values = (args.requests_per_second, args.per_host_requests_per_second, args.delay_ms)
    if any(not math.isfinite(value) or value < 0 for value in values):
        parser.error("rates and --delay-ms must be finite and non-negative")
    for rate in (args.requests_per_second, args.per_host_requests_per_second):
        if rate > 1_000_000 or (rate and 1.0 / rate > 86400):
            parser.error("rates must be 0 or between 1/86400 and 1000000 requests per second")
    result = asyncio.run(benchmark(args))
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
