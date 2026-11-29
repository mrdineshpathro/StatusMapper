"""Result analytics and display-only filtering."""

from __future__ import annotations

from collections import Counter, defaultdict
from math import ceil
from statistics import mean, median
from typing import Sequence
from urllib.parse import urlsplit

from .input import normalize_hostname
from .models import ScanReport, ScanResult


def _percentile(values: Sequence[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, ceil(percentile * len(ordered)) - 1)
    return ordered[index]


def build_summary(results: Sequence[ScanResult], report: ScanReport) -> dict[str, object]:
    """Build summary data shared by terminal and HTML reports."""
    status_counts = Counter(
        result.status_code for result in results if result.status_code is not None
    )
    class_counts: Counter[str] = Counter()
    for result in results:
        if result.status_code is None:
            continue
        if 100 <= result.status_code <= 599:
            class_counts[f"{result.status_code // 100}xx"] += 1
        else:
            class_counts["other"] += 1

    error_counts = Counter(result.error_type for result in results if result.error_type is not None)
    measured = [result for result in results if result.response_time_ms is not None]
    times = [result.response_time_ms for result in measured if result.response_time_ms is not None]
    slowest = sorted(
        measured,
        key=lambda result: result.response_time_ms or 0.0,
        reverse=True,
    )[:5]
    non_transport = sum(
        count for name, count in error_counts.items() if name not in {"invalid_url", "timeout"}
    )
    status_counts_sorted = dict(sorted(status_counts.items()))
    host_status: dict[str, Counter[int]] = defaultdict(Counter)
    host_error_counts: dict[str, Counter[str]] = defaultdict(Counter)
    class_hosts: dict[str, Counter[str]] = defaultdict(Counter)
    for result in results:
        try:
            hostname = normalize_hostname(urlsplit(result.original_url).hostname or "")
        except ValueError:
            hostname = None
        host_key = hostname or "(unknown host)"
        if result.status_code is not None:
            host_status[host_key][result.status_code] += 1
            class_key = (
                f"{result.status_code // 100}xx" if 100 <= result.status_code <= 599 else "other"
            )
            class_hosts[class_key][host_key] += 1
        if result.error_type is not None:
            host_error_counts[host_key][result.error_type] += 1
    host_groups = {
        host: {
            "status_counts": dict(sorted(host_status[host].items())),
            "error_counts": dict(sorted(host_error_counts[host].items())),
        }
        for host in sorted(set(host_status) | set(host_error_counts))
    }
    status_class_groups = {
        name: {
            "count": class_counts.get(name, 0),
            "hosts": dict(sorted(class_hosts[name].items())),
        }
        for name in ("1xx", "2xx", "3xx", "4xx", "5xx", "other")
    }

    return {
        "http_responses": sum(status_counts.values()),
        "status_counts": status_counts_sorted,
        "class_counts": {
            name: class_counts.get(name, 0) for name in ("1xx", "2xx", "3xx", "4xx", "5xx", "other")
        },
        "invalid_urls": error_counts.get("invalid_url", 0),
        "timeouts": error_counts.get("timeout", 0),
        "other_errors": non_transport,
        "error_counts": dict(sorted(error_counts.items())),
        "minimum_ms": min(times) if times else None,
        "maximum_ms": max(times) if times else None,
        "average_ms": mean(times) if times else None,
        "median_ms": median(times) if times else None,
        "p90_ms": _percentile(times, 0.90),
        "p95_ms": _percentile(times, 0.95),
        "host_groups": host_groups,
        "status_class_groups": status_class_groups,
        "expected_count": sum(result.expected is True for result in results),
        "unexpected_count": sum(result.expected is False for result in results),
        "warning_count": sum(len(result.warnings) for result in results),
        "slowest": [
            {
                "original_url": result.original_url,
                "response_time_ms": result.response_time_ms,
            }
            for result in slowest
        ],
        "completed_requests": report.completed_count,
        "valid_requests": report.valid_count,
        "duplicates_found": report.duplicates_found,
        "duplicates_skipped": report.duplicates_skipped,
        "truncated_count": report.truncated_count,
        "elapsed_seconds": report.elapsed_seconds,
        "interrupted": report.interrupted,
        "duration_exceeded": report.duration_exceeded,
    }


def filter_results(
    results: Sequence[ScanResult],
    *,
    status_codes: set[int] | None = None,
    status_classes: set[str] | None = None,
    only_redirects: bool = False,
    only_errors: bool = False,
    only_slow: bool = False,
    slow_threshold_ms: float = 1000.0,
    sort_by: str | None = None,
) -> list[ScanResult]:
    """Filter and sort terminal rows; callers should export the full results."""
    selected = list(results)
    if status_codes:
        selected = [result for result in selected if result.status_code in status_codes]
    if status_classes:

        def class_name(result: ScanResult) -> str:
            status = result.status_code
            if status is None:
                return ""
            return f"{status // 100}xx" if 100 <= status <= 599 else "other"

        selected = [result for result in selected if class_name(result) in status_classes]
    if only_redirects:
        selected = [
            result
            for result in selected
            if result.redirect_count > 0
            or (result.status_code is not None and 300 <= result.status_code < 400)
        ]
    if only_errors:
        selected = [
            result
            for result in selected
            if result.error_type is not None
            or (result.status_code is not None and result.status_code >= 400)
        ]
    if only_slow:
        selected = [
            result
            for result in selected
            if result.response_time_ms is not None and result.response_time_ms >= slow_threshold_ms
        ]

    if sort_by == "url":
        selected.sort(key=lambda result: result.original_url.casefold())
    elif sort_by == "status":
        selected.sort(
            key=lambda result: (
                result.status_code is None,
                result.status_code if result.status_code is not None else 0,
            )
        )
    elif sort_by == "response-time":
        selected.sort(
            key=lambda result: (
                result.response_time_ms is None,
                result.response_time_ms if result.response_time_ms is not None else 0.0,
            )
        )
    return selected
