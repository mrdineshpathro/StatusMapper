"""Manual validation for local result-array and versioned report JSON inputs."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .output import FIELDNAMES, REPORT_SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class LoadedReport:
    """Validated result records and metadata read from one local JSON report."""

    results: list[dict[str, Any]]
    metadata: dict[str, Any]
    schema_version: int | None


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number {value!r} is not permitted")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON object key {key!r} is not permitted")
        value[key] = item
    return value


def _validate_finite_numbers(value: object) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite JSON number is not permitted")
    if isinstance(value, dict):
        for item in value.values():
            _validate_finite_numbers(item)
    elif isinstance(value, list):
        for item in value:
            _validate_finite_numbers(item)


def _validate_record(record: object, index: int) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError(f"result {index} must be a JSON object")
    unknown = set(record) - set(FIELDNAMES)
    if unknown:
        raise ValueError(f"result {index} has unknown fields: {', '.join(sorted(unknown))}")
    url = record.get("original_url")
    if url is not None and not isinstance(url, str):
        raise ValueError(f"result {index} original_url must be a string")
    status = record.get("status_code")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError(
            f"result {index} status_code must be null or an HTTP status from 100 to 599"
        )
    if "response_time_ms" in record:
        value = record["response_time_ms"]
        if value is not None and (
            type(value) not in {int, float} or not math.isfinite(float(value)) or value < 0
        ):
            raise ValueError(
                f"result {index} response_time_ms must be null or a finite non-negative number"
            )
    if (
        "error_type" in record
        and record["error_type"] is not None
        and not isinstance(record["error_type"], str)
    ):
        raise ValueError(f"result {index} error_type must be a string or null")
    if "warnings" in record and (
        not isinstance(record["warnings"], list)
        or any(not isinstance(item, str) for item in record["warnings"])
    ):
        raise ValueError(f"result {index} warnings must be an array of strings")
    if "redirect_hops" in record:
        hops = record["redirect_hops"]
        if not isinstance(hops, list) or any(not isinstance(hop, dict) for hop in hops):
            raise ValueError(f"result {index} redirect_hops must be an array of objects")
        for hop_index, hop in enumerate(hops, start=1):
            if set(hop) - {
                "source_url",
                "status_code",
                "destination_url",
                "cross_host",
                "loop_detected",
            }:
                raise ValueError(f"result {index} redirect hop {hop_index} has unknown fields")
            if not isinstance(hop.get("source_url"), str):
                raise ValueError(f"result {index} redirect hop {hop_index} needs source_url")
            hop_status = hop.get("status_code")
            if type(hop_status) is not int or not 300 <= hop_status <= 399:
                raise ValueError(f"result {index} redirect hop {hop_index} has invalid status_code")
            destination = hop.get("destination_url")
            if destination is not None and not isinstance(destination, str):
                raise ValueError(
                    f"result {index} redirect hop {hop_index} has invalid destination_url"
                )
            cross_host = hop.get("cross_host")
            if cross_host is not None and type(cross_host) is not bool:
                raise ValueError(
                    f"result {index} redirect hop {hop_index} has invalid cross_host flag"
                )
            if "loop_detected" in hop and type(hop["loop_detected"]) is not bool:
                raise ValueError(f"result {index} redirect hop {hop_index} has invalid loop flag")
    for field in (
        "dns_time_ms",
        "connection_time_ms",
        "tls_time_ms",
        "time_to_first_byte_ms",
    ):
        if field in record:
            value = record[field]
            if value is not None and (
                type(value) not in {int, float} or not math.isfinite(float(value)) or value < 0
            ):
                raise ValueError(
                    f"result {index} {field} must be null or a finite non-negative number"
                )
    return record


def load_report(path: str | Path) -> LoadedReport:
    """Read and validate a local legacy result array or schema-versioned report envelope."""
    source = Path(path).expanduser()
    try:
        payload = json.loads(
            source.read_text(encoding="utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"cannot read valid JSON report {source}: {exc}") from exc

    _validate_finite_numbers(payload)
    expected_result_fields: set[str] | None = None
    if isinstance(payload, list):
        records = payload
        metadata: dict[str, Any] = {}
        schema_version = None
    elif isinstance(payload, dict):
        schema_version = payload.get("schema_version")
        if type(schema_version) is not int or schema_version != REPORT_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported report schema_version {schema_version!r}; supported version is {REPORT_SCHEMA_VERSION}"
            )
        if set(payload) != {"schema_version", "metadata", "summary", "results"}:
            raise ValueError(
                "versioned report must contain schema_version, metadata, summary, and results only"
            )
        metadata_value = payload.get("metadata")
        summary_value = payload.get("summary")
        records = payload.get("results")
        if not isinstance(metadata_value, dict):
            raise ValueError("versioned report metadata must be an object")
        if not isinstance(summary_value, dict):
            raise ValueError("versioned report summary must be an object")
        result_fields = metadata_value.get("result_fields")
        if result_fields is not None and (
            not isinstance(result_fields, list)
            or any(not isinstance(field, str) or field not in FIELDNAMES for field in result_fields)
            or len(result_fields) != len(set(result_fields))
        ):
            raise ValueError("metadata.result_fields must be a unique array of known result fields")
        if isinstance(result_fields, list):
            expected_result_fields = set(result_fields)
        metadata = metadata_value
    else:
        raise ValueError("report must be a legacy result array or a versioned report object")

    if not isinstance(records, list):
        raise ValueError("report results must be an array")
    validated: list[dict[str, Any]] = []
    for index, record in enumerate(records, start=1):
        safe_record = _validate_record(record, index)
        if expected_result_fields is not None and set(safe_record) != expected_result_fields:
            raise ValueError(f"result {index} fields do not match metadata.result_fields")
        validated.append(safe_record)
    return LoadedReport(results=validated, metadata=metadata, schema_version=schema_version)
