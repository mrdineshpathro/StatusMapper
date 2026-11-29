"""Shared data structures for input, scan configuration, and results."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

MAX_RETRIES = 100
MAX_DELAY_SECONDS = 86400.0
MAX_REDIRECTS = 100


@dataclass(frozen=True, slots=True)
class InputEntry:
    """One URL candidate; ``request_url`` is never printed or exported."""

    index: int
    line_number: int
    original_url: str
    request_url: str = field(repr=False)
    host: str | None = None
    validation_error: str | None = None
    normalized_url: str | None = None
    quality_warnings: tuple[str, ...] = ()

    @property
    def is_valid(self) -> bool:
        return self.validation_error is None and self.host is not None


@dataclass(slots=True)
class InputBatch:
    """Parsed entries plus duplicate and source accounting."""

    entries: list[InputEntry]
    duplicates_found: int
    duplicates_skipped: int
    source_records: int
    duplicate_entries: list[tuple[int, str]] = field(default_factory=list, repr=False)
    duplicate_fingerprint: str = ""

    @property
    def valid_count(self) -> int:
        return sum(entry.is_valid for entry in self.entries)

    @property
    def invalid_count(self) -> int:
        return len(self.entries) - self.valid_count


@dataclass(frozen=True, slots=True)
class StatusRule:
    """Expected-status rule; omitted host/path components match any value."""

    statuses: tuple[str, ...]
    host: str | None = None
    path: str | None = None


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Request settings; secret-bearing fields are excluded from repr output."""

    concurrency: int = 10
    per_host_concurrency: int = 2
    requests_per_second: float = 5.0
    per_host_requests_per_second: float = 2.0
    request_delay: float = 0.0
    timeout: float = 10.0
    retries: int = 2
    backoff: float = 0.5
    max_backoff: float = 30.0
    retry_http_errors: bool = False
    follow_redirects: bool = True
    max_redirects: int = 10
    verify_tls: bool = True
    user_agent: str = field(default="HTTP-Status-Mapper/1.2.0", repr=False)
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    proxy: str | None = field(default=None, repr=False)
    record_headers: tuple[str, ...] = ()
    max_duration: float | None = None
    pause_every: int | None = None
    pause_seconds: float = 1.0
    connection_failure_threshold: int = 3
    connection_failure_action: str = "pause"
    connection_failure_pause: float = 10.0
    record_redirect_hops: bool = False
    record_timings: bool = False
    rate_limit_action: str = "reduce"
    throttle_after: int = 2
    throttle_factor: float = 0.5
    method: str = "GET"
    head_fallback: bool = False
    accept_header: str = "*/*"
    allow_hosts: tuple[str, ...] = ()
    exclude_hosts: tuple[str, ...] = ()
    exclude_paths: tuple[str, ...] = ()
    normalize_hostnames: bool = False
    strip_fragments: bool = False
    max_header_size: int | None = None
    check_cert_expiry: bool = False
    cert_warning_days: int = 30
    expected_statuses: tuple[str, ...] = ()
    status_rules: tuple[StatusRule, ...] = ()
    omit_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.concurrency < 1 or self.per_host_concurrency < 1:
            raise ValueError("concurrency limits must be positive")
        for name, value in (
            ("requests_per_second", self.requests_per_second),
            ("per_host_requests_per_second", self.per_host_requests_per_second),
        ):
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be finite and non-negative")
        for name, value in (("request_delay", self.request_delay), ("backoff", self.backoff)):
            if not math.isfinite(value) or not 0 <= value <= MAX_DELAY_SECONDS:
                raise ValueError(f"{name} must be finite and between 0 and {MAX_DELAY_SECONDS:g}s")
        if not math.isfinite(self.timeout) or not 0 < self.timeout <= MAX_DELAY_SECONDS:
            raise ValueError(f"timeout must be finite and between 0 and {MAX_DELAY_SECONDS:g}s")
        if self.max_duration is not None and (
            not math.isfinite(self.max_duration) or not 0 < self.max_duration <= MAX_DELAY_SECONDS
        ):
            raise ValueError(
                f"max_duration must be finite and between 0 and {MAX_DELAY_SECONDS:g}s"
            )
        if self.pause_every is not None and (
            type(self.pause_every) is not int or not 1 <= self.pause_every <= 1_000_000
        ):
            raise ValueError("pause_every must be between 1 and 1000000 when configured")
        if (
            not math.isfinite(self.pause_seconds)
            or not 0 <= self.pause_seconds <= MAX_DELAY_SECONDS
        ):
            raise ValueError(f"pause_seconds must be between 0 and {MAX_DELAY_SECONDS:g}s")
        if self.pause_every is not None and self.pause_seconds <= 0:
            raise ValueError("pause_seconds must be positive when pause_every is configured")
        if (
            type(self.connection_failure_threshold) is not int
            or not 1 <= self.connection_failure_threshold <= 1000
        ):
            raise ValueError("connection_failure_threshold must be between 1 and 1000")
        if self.connection_failure_action not in {"pause", "stop"}:
            raise ValueError("connection_failure_action must be pause or stop")
        if not math.isfinite(self.connection_failure_pause) or not (
            0 < self.connection_failure_pause <= MAX_DELAY_SECONDS
        ):
            raise ValueError(
                f"connection_failure_pause must be between 0 and {MAX_DELAY_SECONDS:g}s"
            )
        if not math.isfinite(self.max_backoff) or not 0 < self.max_backoff <= MAX_DELAY_SECONDS:
            raise ValueError(f"max_backoff must be between 0 and {MAX_DELAY_SECONDS:g}s")
        if type(self.retries) is not int or not 0 <= self.retries <= MAX_RETRIES:
            raise ValueError(f"retries must be between 0 and {MAX_RETRIES}")
        if (
            type(self.max_redirects) is not int
            or not 1 <= self.max_redirects <= MAX_REDIRECTS
            or type(self.throttle_after) is not int
            or self.throttle_after < 1
        ):
            raise ValueError("retries, redirects, and throttle threshold are out of range")
        if self.rate_limit_action not in {"reduce", "stop", "ignore"}:
            raise ValueError("rate_limit_action must be reduce, stop, or ignore")
        if not math.isfinite(self.throttle_factor) or not 0 < self.throttle_factor < 1:
            raise ValueError("throttle_factor must be between zero and one")
        if self.method.upper() not in {"GET", "HEAD"}:
            raise ValueError("method must be GET or HEAD")
        if not self.accept_header or any(
            ord(char) < 0x20 and char != "\t" for char in self.accept_header
        ):
            raise ValueError("Accept header must be non-empty and contain no control characters")
        if self.max_header_size is not None and self.max_header_size < 1:
            raise ValueError("max_header_size must be positive")
        if not 0 <= self.cert_warning_days <= 3650:
            raise ValueError("cert_warning_days must be between 0 and 3650")
        if any(not isinstance(item, str) or not item for item in self.expected_statuses):
            raise ValueError("expected status expressions must be non-empty strings")
        for rule in self.status_rules:
            if not rule.statuses:
                raise ValueError("status rules require at least one expected status expression")


@dataclass(frozen=True, slots=True)
class RedirectHop:
    """One observed redirect response, stored with credentials and secret values redacted."""

    source_url: str
    status_code: int
    destination_url: str | None
    cross_host: bool | None = None
    loop_detected: bool = False


@dataclass(frozen=True, slots=True)
class ScanResult:
    """A URL outcome. URL strings and error text are always redacted."""

    input_line: int
    original_url: str
    status_code: int | None
    response_time_ms: float | None
    final_url: str | None
    redirect_count: int
    error_type: str | None
    error: str | None
    response_headers: dict[str, str] = field(default_factory=dict)
    normalized_url: str | None = None
    request_method: str = "GET"
    http_version: str | None = None
    warnings: list[str] = field(default_factory=list)
    certificate_expires_at: str | None = None
    certificate_days_remaining: int | None = None
    expected: bool | None = None
    redirect_hops: list[RedirectHop] = field(default_factory=list)
    dns_time_ms: float | None = None
    connection_time_ms: float | None = None
    tls_time_ms: float | None = None
    time_to_first_byte_ms: float | None = None


@dataclass(slots=True)
class ScanReport:
    """Ordered results and run-level progress information."""

    results: list[ScanResult | None]
    valid_count: int
    completed_count: int
    duplicates_found: int
    duplicates_skipped: int
    elapsed_seconds: float
    interrupted: bool = False
    duration_exceeded: bool = False
    truncated_count: int = 0
    started_at: datetime | None = None
    finished_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ProgressSnapshot:
    """Point-in-time counters for a compact terminal dashboard."""

    event: str
    completed: int
    total: int
    active_requests: int
    status_counts: dict[int, int]
    error_count: int
    requests_per_second: float
    elapsed_seconds: float
    queued_requests: int = 0
    active_urls: int = 0
    failed_requests: int = 0
    eta_seconds: float | None = None


ProgressCallback = Callable[[int, int, float], None]
ResultCallback = Callable[[ScanResult, int, int, float], None]
DashboardCallback = Callable[[ProgressSnapshot], None]
