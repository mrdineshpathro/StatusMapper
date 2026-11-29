"""Local-only status and response-time trend analysis across saved JSON reports."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .comparison import normalize_url_identity
from .models import ScanResult
from .output import _atomic_write
from .redaction import redact_url
from .report_schema import LoadedReport, load_report

TREND_SCHEMA_VERSION = 1


def load_history_reports(paths: Sequence[str | Path]) -> list[LoadedReport]:
    """Load only local paths and validate each report before any scan begins."""
    reports: list[LoadedReport] = []
    for index, path in enumerate(paths, start=1):
        report = load_report(path)
        for record_index, record in enumerate(report.results, start=1):
            if not isinstance(record.get("original_url"), str):
                raise ValueError(
                    f"history report {index} result {record_index} has no original_url; "
                    "export URL identity fields to enable trends"
                )
        reports.append(report)
    return reports


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def build_trends(
    history_reports: Sequence[LoadedReport],
    current_results: Sequence[ScanResult],
    current_metadata: Mapping[str, object],
) -> dict[str, object]:
    """Build time-ordered URL trends, with fixed thresholds for repeat/change flags."""
    runs: list[dict[str, Any]] = []
    for index, report in enumerate(history_reports, start=1):
        runs.append(
            {
                "order": index,
                "timestamp": report.metadata.get("started_at"),
                "run_id": report.metadata.get("run_id"),
                "results": report.results,
            }
        )
    runs.append(
        {
            "order": len(runs) + 1,
            "timestamp": current_metadata.get("started_at"),
            "run_id": current_metadata.get("run_id"),
            "results": [
                {
                    "original_url": result.original_url,
                    "status_code": result.status_code,
                    "error_type": result.error_type,
                    "response_time_ms": result.response_time_ms,
                }
                for result in current_results
            ],
        }
    )

    parsed_times = [_parse_timestamp(run["timestamp"]) for run in runs]
    if all(value is not None for value in parsed_times):
        runs = [run for _time, run in sorted(zip(parsed_times, runs), key=lambda pair: pair[0])]

    series: dict[str, list[dict[str, object]]] = defaultdict(list)
    display_urls: dict[str, str] = {}
    for run in runs:
        timestamp = run["timestamp"]
        run_id = run["run_id"]
        records = run["results"]
        if not isinstance(records, list):
            raise ValueError("historical report results must be arrays")
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        run_urls: dict[str, str] = {}
        for record in records:
            if not isinstance(record, dict):
                raise ValueError("historical report result must be an object")
            url = record.get("original_url")
            if not isinstance(url, str):
                raise ValueError("historical result is missing original_url")
            safe_url = redact_url(url)
            key = normalize_url_identity(safe_url)
            display_urls.setdefault(key, safe_url)
            run_urls.setdefault(key, safe_url)
            grouped[key].append(record)

        # A URL can occur multiple times in one report. Treat that as one run point
        # so duplicate input rows cannot manufacture cross-run status flaps/failures.
        for key, observations in grouped.items():
            statuses = list(
                dict.fromkeys(
                    status
                    for observation in observations
                    if (status := observation.get("status_code")) is not None
                )
            )
            errors = list(
                dict.fromkeys(
                    error
                    for observation in observations
                    if (error := observation.get("error_type")) is not None
                )
            )
            response_times = [
                float(value)
                for observation in observations
                if (value := observation.get("response_time_ms")) is not None
            ]
            mean_response_time = (
                round(sum(response_times) / len(response_times), 3) if response_times else None
            )
            failed = any(
                (type(observation.get("status_code")) is int and observation["status_code"] >= 400)
                or observation.get("error_type") is not None
                for observation in observations
            )
            series[key].append(
                {
                    "timestamp": timestamp,
                    "run_id": run_id,
                    "status_code": statuses[0] if len(statuses) == 1 else None,
                    "status_codes": statuses,
                    "error_type": errors[0] if len(errors) == 1 else None,
                    "error_types": errors,
                    "response_time_ms": mean_response_time,
                    "observation_count": len(observations),
                    "status_varied_within_run": len(statuses) > 1,
                    "failed": failed,
                }
            )

    trends: list[dict[str, object]] = []
    for key, points in sorted(series.items(), key=lambda pair: pair[0]):
        status_change_count = 0
        failure_count = 0
        previous_status: int | None = None
        previous_response_time: float | None = None
        within_run_variation = False
        for point in points:
            status = point["status_code"]
            status_changed = (
                previous_status is not None and status is not None and previous_status != status
            )
            if status_changed:
                status_change_count += 1
            if point["failed"]:
                failure_count += 1
            if point["status_varied_within_run"]:
                within_run_variation = True
            response_time = point["response_time_ms"]
            point["status_changed_from_previous"] = status_changed
            point["response_time_delta_ms"] = (
                round(response_time - previous_response_time, 3)
                if response_time is not None and previous_response_time is not None
                else None
            )
            if status is not None:
                previous_status = status
            if response_time is not None:
                previous_response_time = response_time
        trends.append(
            {
                "url": display_urls[key],
                "points": points,
                "failure_count": failure_count,
                "repeated_failures": failure_count >= 2,
                "status_change_count": status_change_count,
                "frequent_status_changes": status_change_count >= 2,
                "status_varied_within_run": within_run_variation,
            }
        )

    summary = {
        "reports_compared": len(runs),
        "urls_tracked": len(trends),
        "urls_with_status_changes": sum(item["status_change_count"] > 0 for item in trends),
        "urls_with_repeated_failures": sum(item["repeated_failures"] for item in trends),
        "urls_with_frequent_status_changes": sum(
            item["frequent_status_changes"] for item in trends
        ),
        "urls_with_within_run_status_variation": sum(
            item["status_varied_within_run"] for item in trends
        ),
    }
    return {"schema_version": TREND_SCHEMA_VERSION, "summary": summary, "urls": trends}


def write_trends_json(path: str | Path, trends: Mapping[str, object]) -> None:
    """Atomically publish a trend report."""
    _atomic_write(
        path,
        lambda handle: json.dump(trends, handle, ensure_ascii=False, indent=2, allow_nan=False),
    )
