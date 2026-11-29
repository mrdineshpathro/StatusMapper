"""Optional summary-only webhook delivery; no URL rows or credential values are sent."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp

_SUMMARY_KEYS = (
    "http_responses",
    "status_counts",
    "class_counts",
    "invalid_urls",
    "timeouts",
    "other_errors",
    "error_counts",
    "minimum_ms",
    "maximum_ms",
    "average_ms",
    "median_ms",
    "p90_ms",
    "p95_ms",
    "completed_requests",
    "valid_requests",
    "elapsed_seconds",
    "unexpected_count",
    "warning_count",
)


def webhook_payload(summary: dict[str, Any], metadata: dict[str, Any]) -> dict[str, Any]:
    """Build the default privacy-preserving payload (no host groups or URLs)."""
    return {
        "event": "http_status_mapper.scan_complete",
        "run_id": metadata.get("run_id"),
        "tool_version": metadata.get("tool_version"),
        "started_at": metadata.get("started_at"),
        "finished_at": metadata.get("finished_at"),
        "project_label": metadata.get("project_label"),
        "summary": {key: summary.get(key) for key in _SUMMARY_KEYS},
    }


async def send_webhook(
    url: str,
    summary: dict[str, Any],
    metadata: dict[str, Any],
    *,
    timeout_seconds: float = 5.0,
) -> tuple[bool, str | None]:
    """POST one summary payload without following redirects or logging the destination."""
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    try:
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            async with session.post(
                url,
                json=webhook_payload(summary, metadata),
                allow_redirects=False,
            ) as response:
                if 200 <= response.status < 300:
                    return True, None
                return False, f"webhook returned HTTP {response.status}"
    except asyncio.TimeoutError:
        return False, "webhook request timed out"
    except (aiohttp.ClientError, OSError) as exc:
        return False, f"webhook delivery failed ({type(exc).__name__})"
