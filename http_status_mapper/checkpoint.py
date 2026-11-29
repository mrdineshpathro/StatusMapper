"""Safe checkpoint persistence and strict resume validation."""

from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Mapping, Sequence
from urllib.parse import unquote, urlsplit

from . import __version__
from .models import InputBatch, InputEntry, RedirectHop, ScanConfig, ScanResult
from .output import result_record
from .redaction import redact_url, redact_values

SCHEMA_VERSION = 3
_RESULT_FIELDS = {
    "input_line",
    "original_url",
    "status_code",
    "response_time_ms",
    "final_url",
    "redirect_count",
    "error_type",
    "error",
    "response_headers",
    "normalized_url",
    "request_method",
    "http_version",
    "warnings",
    "certificate_expires_at",
    "certificate_days_remaining",
    "expected",
    "redirect_hops",
    "dns_time_ms",
    "connection_time_ms",
    "tls_time_ms",
    "time_to_first_byte_ms",
}
_ERROR_TYPES = {
    "connection_error",
    "dns_error",
    "host_stopped",
    "internal_error",
    "invalid_url",
    "network_error",
    "redirect_error",
    "scope_error",
    "timeout",
    "tls_error",
}
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class CheckpointError(Exception):
    """Raised for unreadable, incompatible, or mismatched checkpoints."""


def _digest(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def input_signature(batch: InputBatch) -> str:
    """Fingerprint parsed input without storing its raw URLs in the checkpoint."""
    return _digest(
        {
            "entries": [
                [entry.line_number, entry.request_url, entry.validation_error]
                for entry in batch.entries
            ],
            "duplicates_found": batch.duplicates_found,
            "duplicate_fingerprint": batch.duplicate_fingerprint,
            "source_records": batch.source_records,
        }
    )


def settings_signature(
    config: ScanConfig,
    *,
    deduplicate: bool,
    max_urls: int | None,
    input_format: str,
    url_column: str,
) -> str:
    """Hash all request-affecting settings; credential values are never persisted."""
    settings = asdict(config)
    # A caller may change the time budget on resume; it does not change a request.
    settings.pop("max_duration", None)
    return _digest(
        {
            "config": settings,
            "deduplicate": deduplicate,
            "max_urls": max_urls,
            "input_format": input_format,
            "url_column": url_column,
        }
    )


def _entry_key(entry: InputEntry) -> str:
    return _digest([entry.line_number, entry.request_url])


def _configured_secrets(config: ScanConfig) -> list[str]:
    secrets = [value for _, value in config.headers if value]
    if config.user_agent:
        secrets.append(config.user_agent)
    if config.proxy:
        try:
            proxy = urlsplit(config.proxy)
            secrets.extend(unquote(value) for value in (proxy.username, proxy.password) if value)
        except ValueError:
            pass
    return secrets


def _result_from_record(
    record: dict[str, object], entry: InputEntry, config: ScanConfig
) -> ScanResult:
    if set(record) != _RESULT_FIELDS:
        raise ValueError("unexpected result fields")
    secrets = _configured_secrets(config)
    safe_original_url = redact_values(entry.original_url, secrets)
    if record["input_line"] != entry.line_number or record["original_url"] != safe_original_url:
        raise ValueError("result does not match its input entry")

    status = record["status_code"]
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("invalid HTTP status")
    elapsed = record["response_time_ms"]
    if elapsed is not None and (
        type(elapsed) not in {int, float} or not math.isfinite(float(elapsed)) or elapsed < 0
    ):
        raise ValueError("invalid response time")
    redirects = record["redirect_count"]
    if type(redirects) is not int or redirects < 0 or redirects > config.max_redirects:
        raise ValueError("invalid redirect count")
    error_type = record["error_type"]
    error = record["error"]
    if error_type is not None and (
        not isinstance(error_type, str) or error_type not in _ERROR_TYPES
    ):
        raise ValueError("invalid error category")
    if error is not None and not isinstance(error, str):
        raise ValueError("invalid error message")
    if status is None:
        if error_type is None or not error:
            raise ValueError("status and error category are inconsistent")
    elif error_type is None:
        if error is not None:
            raise ValueError("status and error message are inconsistent")
    elif error_type != "redirect_error" or status not in _REDIRECT_STATUSES or not error:
        raise ValueError("status and error category are inconsistent")
    final_url = record["final_url"]
    if final_url is not None and not isinstance(final_url, str):
        raise ValueError("invalid final URL")
    normalized_url = record["normalized_url"]
    if normalized_url is not None and not isinstance(normalized_url, str):
        raise ValueError("invalid normalized URL")
    method = record["request_method"]
    if method not in {"GET", "HEAD"}:
        raise ValueError("invalid request method")
    http_version = record["http_version"]
    if http_version is not None and not isinstance(http_version, str):
        raise ValueError("invalid HTTP version")
    warnings = record["warnings"]
    if not isinstance(warnings, list) or any(not isinstance(item, str) for item in warnings):
        raise ValueError("invalid result warnings")
    expires_at = record["certificate_expires_at"]
    if expires_at is not None and not isinstance(expires_at, str):
        raise ValueError("invalid certificate expiry")
    days_remaining = record["certificate_days_remaining"]
    if days_remaining is not None and type(days_remaining) is not int:
        raise ValueError("invalid certificate expiry days")
    expected = record["expected"]
    if expected is not None and type(expected) is not bool:
        raise ValueError("invalid expected-status flag")
    redirect_hops = record["redirect_hops"]
    if not isinstance(redirect_hops, list):
        raise ValueError("invalid redirect-hop list")
    safe_hops: list[RedirectHop] = []
    for hop in redirect_hops:
        if not isinstance(hop, dict) or set(hop) != {
            "source_url",
            "status_code",
            "destination_url",
            "cross_host",
            "loop_detected",
        }:
            raise ValueError("invalid redirect-hop record")
        source_url = hop["source_url"]
        destination_url = hop["destination_url"]
        hop_status = hop["status_code"]
        cross_host = hop["cross_host"]
        loop_detected = hop["loop_detected"]
        if not isinstance(source_url, str) or (
            destination_url is not None and not isinstance(destination_url, str)
        ):
            raise ValueError("invalid redirect-hop URL")
        if type(hop_status) is not int or hop_status not in _REDIRECT_STATUSES:
            raise ValueError("invalid redirect-hop status")
        if cross_host is not None and type(cross_host) is not bool:
            raise ValueError("invalid redirect-hop host flag")
        if type(loop_detected) is not bool:
            raise ValueError("invalid redirect-hop loop flag")
        safe_hops.append(
            RedirectHop(
                source_url=redact_values(redact_url(source_url), secrets),
                status_code=hop_status,
                destination_url=(
                    redact_values(redact_url(destination_url), secrets) if destination_url else None
                ),
                cross_host=cross_host,
                loop_detected=loop_detected,
            )
        )
    if safe_hops and not config.record_redirect_hops:
        raise ValueError("checkpoint contains redirect hops while recording is disabled")

    timing_values: dict[str, float | None] = {}
    for name in ("dns_time_ms", "connection_time_ms", "tls_time_ms", "time_to_first_byte_ms"):
        value = record[name]
        if value is not None and (
            type(value) not in {int, float} or not math.isfinite(float(value)) or value < 0
        ):
            raise ValueError(f"invalid {name}")
        timing_values[name] = float(value) if value is not None else None
    if not config.record_timings and any(value is not None for value in timing_values.values()):
        raise ValueError("checkpoint contains timings while recording is disabled")

    headers = record["response_headers"]
    allowed_headers = {name.casefold() for name in config.record_headers}
    if not isinstance(headers, dict) or any(
        not isinstance(name, str)
        or not isinstance(value, str)
        or name.casefold() not in allowed_headers
        for name, value in headers.items()
    ):
        raise ValueError("invalid response headers")

    safe_headers = {
        name: redact_values(redact_url(value), secrets)
        if name.casefold() == "location"
        else redact_values(value, secrets)
        for name, value in headers.items()
    }
    return ScanResult(
        input_line=entry.line_number,
        original_url=safe_original_url,
        status_code=status,
        response_time_ms=float(elapsed) if elapsed is not None else None,
        final_url=redact_values(redact_url(final_url), secrets) if final_url else None,
        redirect_count=redirects,
        error_type=error_type,
        error=redact_values(error, secrets) if error is not None else None,
        response_headers=safe_headers,
        normalized_url=(
            redact_values(redact_url(entry.normalized_url), secrets)
            if entry.normalized_url and "normalized-url" not in config.omit_fields
            else None
        ),
        request_method=method,
        http_version=(http_version if "http-version" not in config.omit_fields else None),
        warnings=(
            [redact_values(item, secrets) for item in warnings]
            if "warnings" not in config.omit_fields
            else []
        ),
        certificate_expires_at=(expires_at if "certificate" not in config.omit_fields else None),
        certificate_days_remaining=(
            days_remaining if "certificate" not in config.omit_fields else None
        ),
        expected=expected,
        redirect_hops=(safe_hops if "redirect-hops" not in config.omit_fields else []),
        dns_time_ms=(timing_values["dns_time_ms"] if "timings" not in config.omit_fields else None),
        connection_time_ms=(
            timing_values["connection_time_ms"] if "timings" not in config.omit_fields else None
        ),
        tls_time_ms=(timing_values["tls_time_ms"] if "timings" not in config.omit_fields else None),
        time_to_first_byte_ms=(
            timing_values["time_to_first_byte_ms"] if "timings" not in config.omit_fields else None
        ),
    )


def load_checkpoint(
    path: str | Path,
    *,
    batch: InputBatch,
    config: ScanConfig,
    entries: Sequence[InputEntry],
    deduplicate: bool,
    max_urls: int | None,
    input_format: str,
    url_column: str,
) -> dict[int, ScanResult]:
    """Load completed valid results, rejecting changed input/settings."""
    checkpoint_path = Path(path).expanduser()
    try:
        payload = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CheckpointError(f"cannot read checkpoint: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("schema_version") != SCHEMA_VERSION:
        raise CheckpointError("checkpoint format is invalid or unsupported")
    if payload.get("tool_version") != __version__:
        raise CheckpointError("checkpoint was created by a different tool version")
    if payload.get("input_signature") != input_signature(batch):
        raise CheckpointError(
            "input does not match the checkpoint; use a new checkpoint or restore the original input"
        )
    expected_settings = settings_signature(
        config,
        deduplicate=deduplicate,
        max_urls=max_urls,
        input_format=input_format,
        url_column=url_column,
    )
    if payload.get("settings_signature") != expected_settings:
        raise CheckpointError(
            "request settings do not match the checkpoint; resume with the original settings"
        )

    entries_by_key = {_entry_key(entry): entry for entry in entries if entry.is_valid}
    completed = payload.get("completed")
    if not isinstance(completed, list):
        raise CheckpointError("checkpoint completed-results list is invalid")

    restored: dict[int, ScanResult] = {}
    try:
        for item in completed:
            if not isinstance(item, dict):
                raise ValueError
            key = item.get("entry_key")
            entry = entries_by_key.get(key) if isinstance(key, str) else None
            record = item.get("result")
            if entry is None or not isinstance(record, dict):
                raise ValueError
            if entry.index in restored:
                raise ValueError
            restored[entry.index] = _result_from_record(record, entry, config)
    except (TypeError, ValueError, KeyError) as exc:
        raise CheckpointError("checkpoint contains invalid result records") from exc
    return restored


def save_checkpoint(
    path: str | Path,
    *,
    batch: InputBatch,
    config: ScanConfig,
    entries: Sequence[InputEntry],
    results_by_index: Mapping[int, ScanResult],
    deduplicate: bool,
    max_urls: int | None,
    input_format: str,
    url_column: str,
) -> None:
    """Atomically save completed results without raw URLs or request secrets."""
    completed = []
    for entry in entries:
        result = results_by_index.get(entry.index)
        if entry.is_valid and result is not None:
            record = result_record(result)
            record["original_url"] = redact_values(entry.original_url, _configured_secrets(config))
            safe_result = _result_from_record(record, entry, config)
            completed.append(
                {
                    "entry_key": _entry_key(entry),
                    "result": result_record(safe_result),
                }
            )

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "input_signature": input_signature(batch),
        "settings_signature": settings_signature(
            config,
            deduplicate=deduplicate,
            max_urls=max_urls,
            input_format=input_format,
            url_column=url_column,
        ),
        "completed": completed,
    }
    destination = Path(path).expanduser()
    temporary_path: Path | None = None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            json.dump(payload, handle, ensure_ascii=False, indent=2, allow_nan=False)
            handle.write("\n")
        os.replace(temporary_path, destination)
    except BaseException:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
