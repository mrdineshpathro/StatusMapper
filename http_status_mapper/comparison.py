"""Normalized URL comparison for prior JSON results and current scans."""

from __future__ import annotations

import csv
import json
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit, urlunsplit

from .input import normalize_hostname
from .output import _atomic_write
from .redaction import redact_text, redact_url
from .report_schema import load_report

COMPARISON_FIELDS = (
    "change_types",
    "url",
    "previous_url",
    "previous_status_code",
    "status_code",
    "previous_error_type",
    "error_type",
)


def normalize_url_identity(value: str) -> str:
    """Canonical comparison key: lowercase/IDNA host, default port, no fragment.

    Path and query bytes are preserved, except that an empty path is represented as '/'.
    Userinfo is deliberately discarded; URL credentials are not valid scan input.
    """
    try:
        parsed = urlsplit(value)
        hostname = normalize_hostname(parsed.hostname or "")
        scheme = parsed.scheme.casefold()
        if hostname is None:
            return value
        port = parsed.port
        rendered_host = f"[{hostname}]" if ":" in hostname else hostname
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        netloc = rendered_host + (f":{port}" if port is not None and not default_port else "")
        return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
    except ValueError:
        return value


def _records_from_json(path: str | Path) -> list[dict[str, Any]]:
    """Load a prior result array/report only after schema validation."""
    try:
        return load_report(path).results
    except ValueError as exc:
        raise ValueError(f"previous JSON report is invalid: {exc}") from exc


def _safe_record(record: dict[str, Any]) -> dict[str, Any]:
    url = record.get("original_url")
    if not isinstance(url, str):
        raise ValueError("each compared result must contain an original_url string")
    status = record.get("status_code")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("previous report contains an invalid status_code")
    error_type = record.get("error_type")
    if error_type is not None and not isinstance(error_type, str):
        error_type = "unknown_error"
    return {
        "url": redact_url(url),
        "status_code": status,
        "error_type": error_type,
    }


def compare_records(
    current: Sequence[dict[str, Any]],
    previous: Sequence[dict[str, Any]],
) -> dict[str, object]:
    """Compare reports by normalized original URL, pairing duplicates in input order."""
    old_by_key: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    old_counts: dict[str, int] = defaultdict(int)
    new_counts: dict[str, int] = defaultdict(int)
    for record in previous:
        safe = _safe_record(record)
        key = normalize_url_identity(safe["url"])
        old_by_key[key].append(safe)
        old_counts[key] += 1

    changes: list[dict[str, object]] = []
    added = 0
    changed_status = 0
    new_errors = 0
    recovered = 0
    for record in current:
        safe = _safe_record(record)
        key = normalize_url_identity(safe["url"])
        new_counts[key] += 1
        old = old_by_key[key].popleft() if old_by_key[key] else None
        if old is None:
            added += 1
            changes.append(
                {
                    "change_types": ["added"],
                    "url": safe["url"],
                    "previous_url": None,
                    "previous_status_code": None,
                    "status_code": safe["status_code"],
                    "previous_error_type": None,
                    "error_type": safe["error_type"],
                }
            )
            continue

        change_types: list[str] = []
        if (
            old["status_code"] is not None
            and safe["status_code"] is not None
            and (old["status_code"] != safe["status_code"])
        ):
            change_types.append("status_changed")
            changed_status += 1
        if old["error_type"] is None and safe["error_type"] is not None:
            change_types.append("new_error")
            new_errors += 1
        if (
            old["error_type"] is not None
            and safe["error_type"] is None
            and (safe["status_code"] is not None)
        ):
            change_types.append("recovered")
            recovered += 1
        if change_types:
            changes.append(
                {
                    "change_types": change_types,
                    "url": safe["url"],
                    "previous_url": old["url"],
                    "previous_status_code": old["status_code"],
                    "status_code": safe["status_code"],
                    "previous_error_type": old["error_type"],
                    "error_type": safe["error_type"],
                }
            )

    removed = 0
    for key, records in old_by_key.items():
        while records:
            old = records.popleft()
            removed += 1
            changes.append(
                {
                    "change_types": ["removed"],
                    "url": old["url"],
                    "previous_url": old["url"],
                    "previous_status_code": old["status_code"],
                    "status_code": None,
                    "previous_error_type": old["error_type"],
                    "error_type": None,
                }
            )

    return {
        "summary": {
            "added": added,
            "removed": removed,
            "status_changed": changed_status,
            "new_errors": new_errors,
            "recovered": recovered,
        },
        "changes": changes,
    }


def compare_with_json(path: str | Path, current_results: Iterable[Any]) -> dict[str, object]:
    """Load a previous report and compare it to current ``ScanResult`` objects."""
    previous = _records_from_json(path)
    current_records = [
        {
            "original_url": getattr(result, "original_url", None),
            "status_code": getattr(result, "status_code", None),
            "error_type": getattr(result, "error_type", None),
        }
        for result in current_results
    ]
    return compare_records(current_records, previous)


def write_comparison_json(path: str | Path, comparison: dict[str, object]) -> None:
    _atomic_write(
        path,
        lambda handle: json.dump(comparison, handle, ensure_ascii=False, indent=2, allow_nan=False),
    )


def write_comparison_csv(path: str | Path, comparison: dict[str, object]) -> None:
    changes = comparison.get("changes", [])
    if not isinstance(changes, list):
        raise ValueError("comparison changes must be a list")

    def write(handle) -> None:
        writer = csv.DictWriter(handle, fieldnames=COMPARISON_FIELDS, extrasaction="raise")
        writer.writeheader()
        for change in changes:
            if not isinstance(change, dict):
                continue
            row = dict(change)
            row["change_types"] = ";".join(str(item) for item in row.get("change_types", []))
            for key in ("url", "previous_url"):
                if row.get(key):
                    row[key] = redact_text(str(row[key]))
            writer.writerow(row)

    _atomic_write(path, write, newline="")
