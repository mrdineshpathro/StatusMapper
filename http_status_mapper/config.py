"""Built-in scan profiles and validated TOML configuration loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised by Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

PROFILE_SETTINGS: dict[str, dict[str, object]] = {
    "gentle": {
        "concurrency": 2,
        "per_host_concurrency": 1,
        "requests_per_second": 1.0,
        "per_host_requests_per_second": 0.5,
        "timeout": 15.0,
        "retries": 1,
        "backoff": 1.0,
        "max_backoff": 15.0,
    },
    "balanced": {
        "concurrency": 10,
        "per_host_concurrency": 2,
        "requests_per_second": 5.0,
        "per_host_requests_per_second": 2.0,
        "timeout": 10.0,
        "retries": 2,
        "backoff": 0.5,
        "max_backoff": 30.0,
    },
    "custom": {
        "concurrency": 10,
        "per_host_concurrency": 2,
        "requests_per_second": 5.0,
        "per_host_requests_per_second": 2.0,
        "timeout": 10.0,
        "retries": 2,
        "backoff": 0.5,
        "max_backoff": 30.0,
    },
}

_SECTION_KEYS: dict[str, dict[str, str]] = {
    "scan": {
        "profile": "profile",
        "concurrency": "concurrency",
        "per_host_concurrency": "per_host_concurrency",
        "requests_per_second": "requests_per_second",
        "per_host_requests_per_second": "per_host_requests_per_second",
        "request_delay": "request_delay",
        "timeout": "timeout",
        "retries": "retries",
        "backoff": "backoff",
        "max_backoff": "max_backoff",
        "retry_http_errors": "retry_http_errors",
        "follow_redirects": "follow_redirects",
        "max_redirects": "max_redirects",
        "verify_tls": "verify_tls",
        "max_duration": "max_duration",
        "pause_every": "pause_every",
        "pause_seconds": "pause_seconds",
        "connection_failure_threshold": "connection_failure_threshold",
        "connection_failure_action": "connection_failure_action",
        "connection_failure_pause": "connection_failure_pause",
        "record_redirect_hops": "record_redirect_hops",
        "record_timings": "record_timings",
        "rate_limit_action": "rate_limit_action",
        "throttle_after": "throttle_after",
        "throttle_factor": "throttle_factor",
        "method": "method",
        "head_fallback": "head_fallback",
        "accept": "accept_header",
        "user_agent": "user_agent",
        "headers": "header",
        "proxy": "proxy",
        "record_headers": "record_header",
        "max_header_size": "max_header_size",
        "normalize_hostnames": "normalize_hostnames",
        "strip_fragments": "strip_fragments",
        "check_cert_expiry": "check_cert_expiry",
        "cert_warning_days": "cert_warning_days",
    },
    "input": {
        "input": "input",
        "input_format": "input_format",
        "url_column": "url_column",
        "deduplicate": "deduplicate",
        "max_urls": "max_urls",
    },
    "scope": {
        "allow_hosts": "allow_host",
        "exclude_hosts": "exclude_host",
        "exclude_paths": "exclude_path",
    },
    "outputs": {
        "csv": "csv_output",
        "json": "json_output",
        "jsonl": "jsonl_output",
        "report_json": "report_json",
        "html": "html_report",
        "html_theme": "html_theme",
        "markdown": "markdown_output",
        "json_format": "json_format",
        "columns": "columns",
        "exporter": "exporter",
        "exporter_output": "exporter_output",
        "checkpoint": "checkpoint",
        "checkpoint_every": "checkpoint_every",
        "resume": "resume",
    },
    "comparison": {
        "previous_json": "compare",
        "json": "comparison_json",
        "csv": "comparison_csv",
        "history_json": "history_json",
        "trend_json": "trend_json",
    },
    "notifications": {
        "webhook": "webhook",
        "webhook_timeout": "webhook_timeout",
    },
    "reports": {
        "project_label": "project_label",
        "html_page_size": "html_page_size",
        "plain_text": "plain_text",
        "compact_summary": "compact_summary",
        "hide_url_results": "hide_url_results",
        "locale": "locale",
        "omit_fields": "omit_field",
        "retention_days": "retention_days",
        "prune_reports": "prune_reports",
    },
    "automation": {
        "fail_on_status": "fail_on_status",
        "fail_on_status_class": "fail_on_status_class",
        "fail_on_unexpected": "fail_on_unexpected",
    },
    "status_policy": {
        "default": "expect_status",
        "rules": "status_rules",
    },
}


class ConfigFileError(ValueError):
    """Raised when TOML syntax, sections, or values are invalid."""


def load_toml_config(path: str | Path) -> dict[str, Any]:
    """Read supported TOML sections, rejecting unknown keys with an actionable error."""
    source = Path(path).expanduser()
    try:
        data = tomllib.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigFileError(f"cannot read TOML config {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigFileError("configuration root must be a TOML table")

    flattened: dict[str, Any] = {}
    for section, values in data.items():
        if section not in _SECTION_KEYS:
            raise ConfigFileError(
                f"unknown configuration section [{section}]; see --help for supported sections"
            )
        if not isinstance(values, dict):
            raise ConfigFileError(f"[{section}] must contain key/value settings")
        for key, value in values.items():
            destination = _SECTION_KEYS[section].get(key)
            if destination is None:
                raise ConfigFileError(f"unknown key {key!r} in [{section}]")
            if destination in flattened:
                raise ConfigFileError(f"configuration setting {destination!r} is specified twice")
            flattened[destination] = value
    return flattened
