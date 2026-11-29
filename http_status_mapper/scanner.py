"""Bounded async HTTP scanning with pacing, adaptive host policy, and checkpoints."""

from __future__ import annotations

import asyncio
import logging
import math
import socket
import ssl
from collections import Counter, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from functools import lru_cache
from typing import Callable, Mapping, Sequence
from urllib.parse import unquote, urljoin, urlsplit

import aiohttp

from . import __version__
from .input import normalize_hostname, validate_url
from .models import (
    DashboardCallback,
    InputEntry,
    ProgressSnapshot,
    RedirectHop,
    ResultCallback,
    ScanConfig,
    ScanReport,
    ScanResult,
)
from .policy import expected_status_for_url, scope_violation
from .redaction import redact_url, redact_values

LOGGER = logging.getLogger("http_status_mapper")
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MIN_ADAPTIVE_RATE = 0.01


class RequestRateLimiter:
    """Space request starts evenly; zero requests/second disables this limiter."""

    def __init__(self, requests_per_second: float) -> None:
        self._interval = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        self._next_start = 0.0
        self._lock = asyncio.Lock()

    def set_rate(self, requests_per_second: float) -> None:
        self._interval = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        if self._interval:
            self._next_start = max(
                self._next_start,
                asyncio.get_running_loop().time() + self._interval,
            )

    async def wait(self) -> None:
        if self._interval == 0:
            return
        loop = asyncio.get_running_loop()
        async with self._lock:
            now = loop.time()
            scheduled = max(now, self._next_start)
            self._next_start = scheduled + self._interval
        delay = scheduled - loop.time()
        if delay > 0:
            await asyncio.sleep(delay)


class RequestPauseController:
    """Insert an opt-in cooldown before every Nth request batch begins."""

    def __init__(self, every: int | None, pause_seconds: float) -> None:
        self.every = every
        self.pause_seconds = pause_seconds
        self.started_since_pause = 0
        self.pause_until = 0.0
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        if self.every is None:
            return
        loop = asyncio.get_running_loop()
        async with self.lock:
            delay = self.pause_until - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            self.started_since_pause += 1
            if self.started_since_pause >= self.every:
                self.started_since_pause = 0
                self.pause_until = loop.time() + self.pause_seconds


@dataclass(slots=True)
class RequestTimingCapture:
    """Aiohttp trace spans for one HTTP hop; missing callbacks remain unavailable."""

    dns_started_at: float | None = None
    dns_time_ms: float | None = None
    connection_started_at: float | None = None
    connection_time_ms: float | None = None
    time_to_first_byte_ms: float | None = None


@dataclass(slots=True)
class HostState:
    rate_limiter: RequestRateLimiter
    requests_per_second: float
    consecutive_throttle_responses: int = 0
    consecutive_connection_failures: int = 0
    pause_until: float = 0.0
    stopped: bool = False

    @classmethod
    def create(cls, config: ScanConfig) -> HostState:
        return cls(
            rate_limiter=RequestRateLimiter(config.per_host_requests_per_second),
            requests_per_second=config.per_host_requests_per_second,
        )

    async def wait_until_available(self) -> bool:
        if self.stopped:
            return False
        delay = self.pause_until - asyncio.get_running_loop().time()
        if delay > 0:
            await asyncio.sleep(delay)
        return not self.stopped

    def observe_connection_failure(self, config: ScanConfig) -> None:
        self.consecutive_connection_failures += 1
        if self.consecutive_connection_failures < config.connection_failure_threshold:
            return
        self.consecutive_connection_failures = 0
        if config.connection_failure_action == "stop":
            self.stopped = True
            LOGGER.warning(
                "host_stopped_after_connection_failures",
                extra={"event": "host_stopped_after_connection_failures"},
            )
        else:
            self.pause_until = max(
                self.pause_until,
                asyncio.get_running_loop().time() + config.connection_failure_pause,
            )
            LOGGER.warning(
                "host_paused_after_connection_failures",
                extra={"event": "host_paused_after_connection_failures"},
            )

    def observe_success(self) -> None:
        self.consecutive_connection_failures = 0

    def observe_status(self, status_code: int, config: ScanConfig) -> None:
        self.observe_success()
        if status_code not in {429, 503}:
            self.consecutive_throttle_responses = 0
            return

        self.consecutive_throttle_responses += 1
        if self.consecutive_throttle_responses < config.throttle_after:
            return
        self.consecutive_throttle_responses = 0

        if config.rate_limit_action == "stop":
            self.stopped = True
            LOGGER.warning(
                "host_stopped_after_throttling",
                extra={"event": "host_stopped_after_throttling", "status_code": status_code},
            )
        elif config.rate_limit_action == "reduce":
            if self.requests_per_second <= 0:
                self.stopped = True
                LOGGER.warning(
                    "host_stopped_without_adaptive_rate",
                    extra={
                        "event": "host_stopped_without_adaptive_rate",
                        "status_code": status_code,
                    },
                )
                return
            updated_rate = self.requests_per_second * config.throttle_factor
            if updated_rate < MIN_ADAPTIVE_RATE:
                self.stopped = True
                LOGGER.warning(
                    "host_stopped_at_minimum_adaptive_rate",
                    extra={
                        "event": "host_stopped_at_minimum_adaptive_rate",
                        "status_code": status_code,
                    },
                )
            else:
                self.requests_per_second = updated_rate
                self.rate_limiter.set_rate(updated_rate)
                LOGGER.warning(
                    "host_request_rate_reduced",
                    extra={
                        "event": "host_request_rate_reduced",
                        "status_code": status_code,
                        "requests_per_second": round(updated_rate, 6),
                    },
                )


def _retry_after_seconds(value: str | None) -> float | None:
    """Parse Retry-After as delta seconds or an HTTP date."""
    if not value:
        return None
    try:
        delay = float(value.strip())
        return max(0.0, delay) if math.isfinite(delay) else None
    except ValueError:
        pass

    try:
        retry_at = parsedate_to_datetime(value)
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _backoff_delay(config: ScanConfig, retry_index: int, retry_after: float | None = None) -> float:
    """Calculate capped exponential backoff, respecting Retry-After when possible."""
    delay = min(config.backoff, config.max_backoff)
    for _ in range(retry_index):
        if delay >= config.max_backoff:
            break
        delay = min(config.max_backoff, delay * 2.0)
    if retry_after is not None:
        delay = max(delay, min(retry_after, config.max_backoff))
    return min(delay, config.max_backoff)


@lru_cache(maxsize=64)
def _configured_secrets(config: ScanConfig) -> tuple[str, ...]:
    secret_values = [value for _, value in config.headers if value]
    if config.user_agent:
        secret_values.append(config.user_agent)
    if config.proxy:
        try:
            proxy_parts = urlsplit(config.proxy)
            secret_values.extend(
                unquote(value) for value in (proxy_parts.username, proxy_parts.password) if value
            )
        except ValueError:
            pass
    return tuple(secret_values)


def _safe_url(value: str, config: ScanConfig) -> str:
    return redact_values(redact_url(value), _configured_secrets(config))


def _cross_host_redirect(source: str, destination: str) -> bool | None:
    try:
        source_host = normalize_hostname(urlsplit(source).hostname or "")
        destination_host = normalize_hostname(urlsplit(destination).hostname or "")
    except ValueError:
        return None
    if source_host is None or destination_host is None:
        return None
    return source_host != destination_host


def _redirect_hop(
    source: str,
    status_code: int,
    destination: str | None,
    config: ScanConfig,
    *,
    loop_detected: bool = False,
) -> RedirectHop:
    return RedirectHop(
        source_url=_safe_url(source, config),
        status_code=status_code,
        destination_url=_safe_url(destination, config) if destination else None,
        cross_host=(_cross_host_redirect(source, destination) if destination is not None else None),
        loop_detected=loop_detected,
    )


def _error_text(exc: BaseException, config: ScanConfig) -> str:
    if isinstance(exc, (aiohttp.ClientSSLError, aiohttp.ServerFingerprintMismatch)):
        detail = "TLS handshake or certificate verification failed"
    elif isinstance(exc, aiohttp.ClientResponseError):
        raw_detail = str(exc).casefold()
        if "bytes when reading" in raw_detail or "response line" in raw_detail:
            detail = "response header line or field exceeded the configured size limit"
        else:
            detail = f"HTTP response parsing failed with status {exc.status}"
    else:
        detail = redact_values(str(exc).strip(), _configured_secrets(config))
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


def _origin(value: str) -> tuple[str, str, int] | None:
    """Return a normalized HTTP origin, including its effective port."""
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.casefold()
        hostname = normalize_hostname(parsed.hostname or "")
        explicit_port = parsed.port
        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return None
    if scheme not in {"http", "https"} or hostname is None:
        return None
    return scheme, hostname, port


def _headers_for_url(
    entry: InputEntry, current_url: str, config: ScanConfig
) -> dict[str, str] | None:
    """Do not forward caller-supplied headers or User-Agent across redirect origins."""
    if _origin(entry.request_url) != _origin(current_url):
        return None
    headers = dict(config.headers)
    default_user_agent = f"HTTP-Status-Mapper/{__version__}"
    if config.user_agent != default_user_agent:
        headers["User-Agent"] = config.user_agent
    return headers or None


def _trace_timing(trace_context: object) -> RequestTimingCapture | None:
    candidate = getattr(trace_context, "trace_request_ctx", None)
    return candidate if isinstance(candidate, RequestTimingCapture) else None


def _make_trace_config() -> aiohttp.TraceConfig:
    """Capture public aiohttp DNS and connection-creation trace spans."""
    trace = aiohttp.TraceConfig()

    async def dns_start(_session, context, _params) -> None:
        capture = _trace_timing(context)
        if capture is not None:
            capture.dns_started_at = asyncio.get_running_loop().time()

    async def dns_end(_session, context, _params) -> None:
        capture = _trace_timing(context)
        if capture is not None and capture.dns_started_at is not None:
            capture.dns_time_ms = round(
                (asyncio.get_running_loop().time() - capture.dns_started_at) * 1000.0, 3
            )
            capture.dns_started_at = None

    async def connection_start(_session, context, _params) -> None:
        capture = _trace_timing(context)
        if capture is not None:
            capture.connection_started_at = asyncio.get_running_loop().time()

    async def connection_end(_session, context, _params) -> None:
        capture = _trace_timing(context)
        if capture is not None and capture.connection_started_at is not None:
            capture.connection_time_ms = round(
                (asyncio.get_running_loop().time() - capture.connection_started_at) * 1000.0,
                3,
            )
            capture.connection_started_at = None

    trace.on_dns_resolvehost_start.append(dns_start)
    trace.on_dns_resolvehost_end.append(dns_end)
    trace.on_connection_create_start.append(connection_start)
    trace.on_connection_create_end.append(connection_end)
    return trace


@asynccontextmanager
async def _tracked_request(request_context, on_start, on_end, timings=None):
    """Bracket one in-flight request and measure TTFB when capture is enabled."""
    try:
        if on_start is not None:
            on_start()
        request_started_at = asyncio.get_running_loop().time()
        async with request_context as response:
            if timings is not None:
                timings.time_to_first_byte_ms = round(
                    (asyncio.get_running_loop().time() - request_started_at) * 1000.0, 3
                )
            yield response
    finally:
        if on_end is not None:
            on_end()


def _make_error_result(
    entry: InputEntry,
    config: ScanConfig,
    *,
    error_type: str,
    error: str,
    elapsed_ms: float | None,
    redirect_count: int = 0,
    final_url: str | None = None,
    status_code: int | None = None,
    response_headers: dict[str, str] | None = None,
    request_method: str | None = None,
    http_version: str | None = None,
    warnings: Sequence[str] = (),
    certificate_expires_at: str | None = None,
    certificate_days_remaining: int | None = None,
    redirect_hops: Sequence[RedirectHop] = (),
    timing_capture: RequestTimingCapture | None = None,
) -> ScanResult:
    timings_enabled = config.record_timings and "timings" not in config.omit_fields
    return ScanResult(
        input_line=entry.line_number,
        original_url=redact_values(entry.original_url, _configured_secrets(config)),
        status_code=status_code,
        response_time_ms=round(elapsed_ms, 3) if elapsed_ms is not None else None,
        final_url=(
            _safe_url(final_url, config)
            if final_url and "final-url" not in config.omit_fields
            else None
        ),
        redirect_count=redirect_count,
        error_type=error_type,
        error=redact_values(error, _configured_secrets(config)),
        response_headers=(
            response_headers or {} if "response-headers" not in config.omit_fields else {}
        ),
        normalized_url=(
            redact_values(entry.normalized_url, _configured_secrets(config))
            if entry.normalized_url and "normalized-url" not in config.omit_fields
            else None
        ),
        request_method=request_method or config.method,
        http_version=http_version if "http-version" not in config.omit_fields else None,
        warnings=(
            list(dict.fromkeys((*entry.quality_warnings, *warnings)))
            if "warnings" not in config.omit_fields
            else []
        ),
        certificate_expires_at=(
            certificate_expires_at if "certificate" not in config.omit_fields else None
        ),
        certificate_days_remaining=(
            certificate_days_remaining if "certificate" not in config.omit_fields else None
        ),
        expected=expected_status_for_url(
            entry.request_url, status_code, config.expected_statuses, config.status_rules
        ),
        redirect_hops=(
            list(redirect_hops)
            if config.record_redirect_hops and "redirect-hops" not in config.omit_fields
            else []
        ),
        dns_time_ms=(
            timing_capture.dns_time_ms if timings_enabled and timing_capture is not None else None
        ),
        connection_time_ms=(
            timing_capture.connection_time_ms
            if timings_enabled and timing_capture is not None
            else None
        ),
        tls_time_ms=None,
        time_to_first_byte_ms=(
            timing_capture.time_to_first_byte_ms
            if timings_enabled and timing_capture is not None
            else None
        ),
    )


def _response_http_version(response: aiohttp.ClientResponse) -> str | None:
    version = response.version
    major = getattr(version, "major", None)
    minor = getattr(version, "minor", None)
    return f"HTTP/{major}.{minor}" if isinstance(major, int) and isinstance(minor, int) else None


def _certificate_expiry(
    response: aiohttp.ClientResponse, config: ScanConfig
) -> tuple[str | None, int | None, str | None]:
    """Read only the public certificate notAfter field from the verified TLS peer."""
    if not config.check_cert_expiry or response.url.scheme.casefold() != "https":
        return None, None, None
    try:
        connection = response.connection
        transport = connection.transport if connection is not None else None
        if transport is None:
            protocol = getattr(response, "_protocol", None)
            transport = getattr(protocol, "transport", None)
        ssl_object = transport.get_extra_info("ssl_object") if transport is not None else None
        certificate = ssl_object.getpeercert() if ssl_object is not None else None
        not_after = certificate.get("notAfter") if isinstance(certificate, dict) else None
        if not isinstance(not_after, str):
            return None, None, None
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        days_remaining = math.floor((expires - datetime.now(timezone.utc)).total_seconds() / 86400)
        warning = (
            f"TLS certificate expires in {days_remaining} day(s)"
            if days_remaining <= config.cert_warning_days
            else None
        )
        return expires.isoformat().replace("+00:00", "Z"), days_remaining, warning
    except (AttributeError, OSError, TypeError, ValueError, OverflowError):
        return None, None, None


def _selected_response_headers(
    headers: aiohttp.typedefs.LooseHeaders,
    selected: Sequence[str],
    config: ScanConfig,
) -> dict[str, str]:
    if not selected or "response-headers" in config.omit_fields or not isinstance(headers, Mapping):
        return {}
    recorded: dict[str, str] = {}
    secrets = _configured_secrets(config)
    for name in selected:
        value = headers.get(name)
        if value is None:
            continue
        text = str(value)
        if name.lower() == "location":
            text = redact_url(text)
        recorded[name] = redact_values(text, secrets)
    return recorded


async def _scan_one(
    entry: InputEntry,
    session: aiohttp.ClientSession,
    config: ScanConfig,
    global_rate_limiter: RequestRateLimiter,
    host_limits: dict[str, asyncio.Semaphore],
    host_states: dict[str, HostState],
    pause_controller: RequestPauseController,
    on_request_start: Callable[[], None] | None = None,
    on_request_end: Callable[[], None] | None = None,
) -> ScanResult:
    started = asyncio.get_running_loop().time()
    redirect_hops: list[RedirectHop] = []
    timing_capture: RequestTimingCapture | None = None

    def make_error_result(**kwargs) -> ScanResult:
        return _make_error_result(
            entry,
            config,
            redirect_hops=redirect_hops,
            timing_capture=timing_capture,
            **kwargs,
        )

    initial_scope_error = scope_violation(entry.request_url, config)
    if initial_scope_error:
        return make_error_result(
            error_type="scope_error",
            error=f"Request rejected by scope controls: {initial_scope_error}",
            elapsed_ms=None,
        )

    for attempt in range(config.retries + 1):
        redirect_hops = []
        timing_capture = None
        current_url = entry.request_url
        current_method = config.method.upper()
        redirect_count = 0
        last_response_url: str | None = None
        last_status: int | None = None
        last_http_version: str | None = None
        redirect_location_header: str | None = None
        warnings: list[str] = []
        certificate_expires_at: str | None = None
        certificate_days_remaining: int | None = None
        try:
            visited: set[tuple[object, ...]] = set()
            while True:
                host, validation_error = validate_url(current_url)
                if validation_error or host is None:
                    elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
                    redirect_problem = redirect_count > 0
                    return make_error_result(
                        error_type="redirect_error" if redirect_problem else "network_error",
                        error=f"Invalid redirect URL: {validation_error or 'missing hostname'}",
                        elapsed_ms=elapsed_ms,
                        redirect_count=redirect_count,
                        final_url=last_response_url,
                        status_code=last_status if redirect_problem else None,
                        request_method=current_method,
                        http_version=last_http_version,
                        warnings=warnings,
                        certificate_expires_at=certificate_expires_at,
                        certificate_days_remaining=certificate_days_remaining,
                    )
                scope_error = scope_violation(current_url, config)
                if scope_error:
                    elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
                    redirect_problem = redirect_count > 0
                    return make_error_result(
                        error_type="redirect_error" if redirect_problem else "scope_error",
                        error=f"Request rejected by scope controls: {scope_error}",
                        elapsed_ms=elapsed_ms,
                        redirect_count=redirect_count,
                        final_url=last_response_url,
                        status_code=last_status if redirect_problem else None,
                        request_method=current_method,
                        http_version=last_http_version,
                        warnings=warnings,
                        certificate_expires_at=certificate_expires_at,
                        certificate_days_remaining=certificate_days_remaining,
                    )

                try:
                    parts = urlsplit(current_url)
                    origin = _origin(current_url)
                    loop_key = (
                        (*origin, parts.path or "/", parts.query) if origin else (current_url,)
                    )
                except ValueError:
                    loop_key = (current_url,)
                if not visited:
                    visited.add(loop_key)

                host_limit = host_limits.setdefault(
                    host, asyncio.Semaphore(config.per_host_concurrency)
                )
                host_state = host_states.setdefault(host, HostState.create(config))
                if not await host_state.wait_until_available():
                    return make_error_result(
                        error_type="host_stopped",
                        error="Requests to this hostname stopped after repeated connection failures or throttling responses",
                        elapsed_ms=None,
                        redirect_count=redirect_count,
                        final_url=last_response_url,
                        status_code=last_status,
                        request_method=current_method,
                        http_version=last_http_version,
                        warnings=warnings,
                    )

                redirect_to: str | None = None
                should_retry_status = False
                retry_after: float | None = None
                status_code = 0
                final_url: str | None = None
                response_headers: dict[str, str] = {}
                response_http_version: str | None = None

                async with host_limit:
                    if config.request_delay:
                        await asyncio.sleep(config.request_delay)
                    await host_state.rate_limiter.wait()
                    await global_rate_limiter.wait()
                    await pause_controller.wait()
                    if not await host_state.wait_until_available():
                        return make_error_result(
                            error_type="host_stopped",
                            error="Requests to this hostname stopped after repeated connection failures or throttling responses",
                            elapsed_ms=None,
                            redirect_count=redirect_count,
                            final_url=last_response_url,
                            status_code=last_status,
                            request_method=current_method,
                            http_version=last_http_version,
                            warnings=warnings,
                        )

                    if config.record_timings:
                        timing_capture = RequestTimingCapture()
                    async with _tracked_request(
                        session.request(
                            current_method,
                            current_url,
                            allow_redirects=False,
                            proxy=config.proxy,
                            headers=_headers_for_url(entry, current_url, config),
                            trace_request_ctx=timing_capture,
                        ),
                        on_request_start,
                        on_request_end,
                        timing_capture,
                    ) as response:
                        status_code = response.status
                        response_url = str(response.url)
                        last_response_url = response_url
                        last_status = status_code
                        response_http_version = _response_http_version(response)
                        last_http_version = response_http_version
                        host_state.observe_status(status_code, config)
                        location = response.headers.get("Location")
                        selected_headers = _selected_response_headers(
                            response.headers,
                            config.record_headers,
                            config,
                        )
                        if config.check_cert_expiry:
                            (
                                observed_expiry,
                                observed_days_remaining,
                                certificate_warning,
                            ) = _certificate_expiry(response, config)
                            if observed_expiry is not None:
                                certificate_expires_at = observed_expiry
                                certificate_days_remaining = observed_days_remaining
                            if certificate_warning:
                                warnings.append(certificate_warning)
                            elif (
                                observed_expiry is None
                                and response.url.scheme.casefold() == "https"
                            ):
                                warnings.append(
                                    "TLS certificate expiry metadata unavailable for this HTTPS response"
                                )

                        is_redirect = status_code in REDIRECT_STATUSES
                        candidate_url = (
                            urljoin(response_url, location) if is_redirect and location else None
                        )
                        cross_host = (
                            _cross_host_redirect(response_url, candidate_url)
                            if candidate_url is not None
                            else None
                        )
                        if is_redirect:
                            if location:
                                if cross_host:
                                    warnings.append("cross-host redirect detected")
                                try:
                                    source_scheme = urlsplit(response_url).scheme.casefold()
                                    candidate_scheme = urlsplit(
                                        candidate_url or ""
                                    ).scheme.casefold()
                                except ValueError:
                                    source_scheme = candidate_scheme = ""
                                if source_scheme == "https" and candidate_scheme == "http":
                                    warnings.append("HTTPS-to-HTTP redirect downgrade")
                            else:
                                warnings.append(
                                    f"HTTP {status_code} redirect response is missing a Location header"
                                )
                            if config.record_redirect_hops:
                                redirect_hops.append(
                                    _redirect_hop(response_url, status_code, candidate_url, config)
                                )

                        if is_redirect and config.follow_redirects and location and candidate_url:
                            if redirect_count >= config.max_redirects:
                                elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
                                return make_error_result(
                                    error_type="redirect_error",
                                    error=f"Too many redirects (limit {config.max_redirects})",
                                    elapsed_ms=elapsed_ms,
                                    redirect_count=redirect_count,
                                    final_url=response_url,
                                    status_code=status_code,
                                    response_headers=selected_headers,
                                    request_method=current_method,
                                    http_version=response_http_version,
                                    warnings=warnings,
                                    certificate_expires_at=certificate_expires_at,
                                    certificate_days_remaining=certificate_days_remaining,
                                )

                            redirect_host, redirect_error = validate_url(candidate_url)
                            if redirect_error or redirect_host is None:
                                elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
                                return make_error_result(
                                    error_type="redirect_error",
                                    error=(
                                        "Invalid redirect URL: "
                                        f"{redirect_error or 'missing hostname'}"
                                    ),
                                    elapsed_ms=elapsed_ms,
                                    redirect_count=redirect_count,
                                    final_url=response_url,
                                    status_code=status_code,
                                    response_headers=selected_headers,
                                    request_method=current_method,
                                    http_version=response_http_version,
                                    warnings=warnings,
                                    certificate_expires_at=certificate_expires_at,
                                    certificate_days_remaining=certificate_days_remaining,
                                )
                            scope_error = scope_violation(candidate_url, config)
                            if scope_error:
                                elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
                                return make_error_result(
                                    error_type="redirect_error",
                                    error=f"Redirect rejected by scope controls: {scope_error}",
                                    elapsed_ms=elapsed_ms,
                                    redirect_count=redirect_count,
                                    final_url=response_url,
                                    status_code=status_code,
                                    response_headers=selected_headers,
                                    request_method=current_method,
                                    http_version=response_http_version,
                                    warnings=warnings,
                                    certificate_expires_at=certificate_expires_at,
                                    certificate_days_remaining=certificate_days_remaining,
                                )
                            try:
                                candidate_parts = urlsplit(candidate_url)
                                candidate_origin = _origin(candidate_url)
                                candidate_key = (
                                    (
                                        *candidate_origin,
                                        candidate_parts.path or "/",
                                        candidate_parts.query,
                                    )
                                    if candidate_origin
                                    else (candidate_url,)
                                )
                            except ValueError:
                                candidate_key = (candidate_url,)
                            if candidate_key in visited:
                                if config.record_redirect_hops and redirect_hops:
                                    redirect_hops[-1] = replace(
                                        redirect_hops[-1], loop_detected=True
                                    )
                                warnings.append("redirect loop detected")
                                elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
                                return make_error_result(
                                    error_type="redirect_error",
                                    error="Redirect loop detected",
                                    elapsed_ms=elapsed_ms,
                                    redirect_count=redirect_count,
                                    final_url=response_url,
                                    status_code=status_code,
                                    response_headers=selected_headers,
                                    request_method=current_method,
                                    http_version=response_http_version,
                                    warnings=warnings,
                                    certificate_expires_at=certificate_expires_at,
                                    certificate_days_remaining=certificate_days_remaining,
                                )
                            visited.add(candidate_key)
                            if "location" in selected_headers:
                                redirect_location_header = selected_headers["location"]
                            redirect_to = candidate_url
                        elif (
                            current_method == "HEAD"
                            and config.head_fallback
                            and status_code in {405, 501}
                        ):
                            current_method = "GET"
                            continue
                        else:
                            final_url = response_url
                            response_headers = selected_headers
                            retry_after = _retry_after_seconds(response.headers.get("Retry-After"))
                            should_retry_status = (
                                config.retry_http_errors
                                and (status_code == 429 or 500 <= status_code <= 599)
                                and attempt < config.retries
                                and not host_state.stopped
                            )

                if redirect_to is not None:
                    current_url = redirect_to
                    redirect_count += 1
                    continue
                break

            if redirect_location_header is not None:
                response_headers.setdefault("location", redirect_location_header)
            if should_retry_status:
                await asyncio.sleep(_backoff_delay(config, attempt, retry_after))
                LOGGER.info(
                    "http_status_retry",
                    extra={
                        "event": "http_status_retry",
                        "status_code": status_code,
                        "attempt": attempt + 1,
                    },
                )
                continue

            elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
            return ScanResult(
                input_line=entry.line_number,
                original_url=redact_values(entry.original_url, _configured_secrets(config)),
                status_code=status_code,
                response_time_ms=round(elapsed_ms, 3),
                final_url=(
                    _safe_url(final_url, config)
                    if final_url and "final-url" not in config.omit_fields
                    else None
                ),
                redirect_count=redirect_count,
                error_type=None,
                error=None,
                response_headers=(
                    response_headers if "response-headers" not in config.omit_fields else {}
                ),
                normalized_url=(
                    redact_values(entry.normalized_url, _configured_secrets(config))
                    if entry.normalized_url and "normalized-url" not in config.omit_fields
                    else None
                ),
                request_method=current_method,
                http_version=(
                    last_http_version if "http-version" not in config.omit_fields else None
                ),
                warnings=(
                    list(dict.fromkeys((*entry.quality_warnings, *warnings)))
                    if "warnings" not in config.omit_fields
                    else []
                ),
                certificate_expires_at=(
                    certificate_expires_at if "certificate" not in config.omit_fields else None
                ),
                certificate_days_remaining=(
                    certificate_days_remaining if "certificate" not in config.omit_fields else None
                ),
                expected=expected_status_for_url(
                    entry.request_url, status_code, config.expected_statuses, config.status_rules
                ),
                redirect_hops=(
                    list(redirect_hops)
                    if config.record_redirect_hops and "redirect-hops" not in config.omit_fields
                    else []
                ),
                dns_time_ms=(
                    timing_capture.dns_time_ms
                    if config.record_timings
                    and "timings" not in config.omit_fields
                    and timing_capture is not None
                    else None
                ),
                connection_time_ms=(
                    timing_capture.connection_time_ms
                    if config.record_timings
                    and "timings" not in config.omit_fields
                    and timing_capture is not None
                    else None
                ),
                tls_time_ms=None,
                time_to_first_byte_ms=(
                    timing_capture.time_to_first_byte_ms
                    if config.record_timings
                    and "timings" not in config.omit_fields
                    and timing_capture is not None
                    else None
                ),
            )

        except (asyncio.TimeoutError, TimeoutError):
            if attempt < config.retries:
                LOGGER.info(
                    "request_retry",
                    extra={"event": "request_retry", "reason": "timeout", "attempt": attempt + 1},
                )
                await asyncio.sleep(_backoff_delay(config, attempt))
                continue
            elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
            return make_error_result(
                error_type="timeout",
                error=f"Request timed out after {config.timeout:g} seconds",
                elapsed_ms=elapsed_ms,
                redirect_count=redirect_count,
                final_url=last_response_url,
                status_code=last_status if last_status in REDIRECT_STATUSES else None,
                request_method=current_method,
                http_version=last_http_version,
                warnings=warnings,
                certificate_expires_at=certificate_expires_at,
                certificate_days_remaining=certificate_days_remaining,
            )
        except aiohttp.ClientError as exc:
            if isinstance(exc, (aiohttp.ClientSSLError, aiohttp.ServerFingerprintMismatch)):
                error_type = "tls_error"
                can_retry = False
            elif isinstance(exc, aiohttp.ClientConnectorError) and isinstance(
                getattr(exc, "os_error", None), socket.gaierror
            ):
                error_type = "dns_error"
                can_retry = True
            elif isinstance(exc, aiohttp.ClientConnectionError):
                error_type = "connection_error"
                can_retry = True
            else:
                error_type = "connection_error"
                can_retry = False
            if error_type in {"dns_error", "connection_error"}:
                host_state.observe_connection_failure(config)
            if can_retry and attempt < config.retries:
                LOGGER.info(
                    "request_retry",
                    extra={
                        "event": "request_retry",
                        "reason": error_type,
                        "attempt": attempt + 1,
                    },
                )
                await asyncio.sleep(_backoff_delay(config, attempt))
                continue

            elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
            return make_error_result(
                error_type=error_type,
                error=_error_text(exc, config),
                elapsed_ms=elapsed_ms,
                redirect_count=redirect_count,
                final_url=last_response_url,
                status_code=last_status if last_status in REDIRECT_STATUSES else None,
                request_method=current_method,
                http_version=last_http_version,
                warnings=warnings,
                certificate_expires_at=certificate_expires_at,
                certificate_days_remaining=certificate_days_remaining,
            )
        except Exception as exc:  # keep one unexpected URL failure from stopping the batch
            elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
            return make_error_result(
                error_type="internal_error",
                error=_error_text(exc, config),
                elapsed_ms=elapsed_ms,
                redirect_count=redirect_count,
                final_url=last_response_url,
                status_code=last_status if last_status in REDIRECT_STATUSES else None,
                request_method=current_method,
                http_version=last_http_version,
                warnings=warnings,
                certificate_expires_at=certificate_expires_at,
                certificate_days_remaining=certificate_days_remaining,
            )

    elapsed_ms = (asyncio.get_running_loop().time() - started) * 1000.0
    return make_error_result(
        error_type="internal_error",
        error="Request ended without a response",
        elapsed_ms=elapsed_ms,
    )


async def scan_entries(
    entries: Sequence[InputEntry],
    config: ScanConfig,
    *,
    duplicates_found: int = 0,
    duplicates_skipped: int = 0,
    truncated_count: int = 0,
    resume_results: Mapping[int, ScanResult] | None = None,
    on_result: ResultCallback | None = None,
    on_progress: DashboardCallback | None = None,
) -> ScanReport:
    """Scan with a bounded queue, preserving entry order in the returned report."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    started_at = datetime.now(timezone.utc)
    results: list[ScanResult | None] = [None] * len(entries)
    valid_entries: list[InputEntry] = []
    restored = dict(resume_results or {})
    completed_count = 0

    for entry in entries:
        if entry.is_valid:
            if entry.index in restored:
                results[entry.index] = restored[entry.index]
                completed_count += 1
            else:
                valid_entries.append(entry)
        else:
            results[entry.index] = ScanResult(
                input_line=entry.line_number,
                original_url=redact_values(entry.original_url, _configured_secrets(config)),
                status_code=None,
                response_time_ms=None,
                final_url=None,
                redirect_count=0,
                error_type="invalid_url",
                error=redact_values(
                    entry.validation_error or "URL has no valid hostname",
                    _configured_secrets(config),
                ),
                response_headers={},
                normalized_url=(
                    redact_values(entry.normalized_url, _configured_secrets(config))
                    if entry.normalized_url and "normalized-url" not in config.omit_fields
                    else None
                ),
                request_method=config.method,
                warnings=(
                    list(entry.quality_warnings) if "warnings" not in config.omit_fields else []
                ),
            )

    total_valid = sum(entry.is_valid for entry in entries)
    initial_completed = completed_count
    active_requests = 0
    active_urls = 0
    status_counts: Counter[int] = Counter(
        result.status_code
        for result in results
        if result is not None and result.status_code is not None
    )
    error_count = sum(result is not None and result.error_type is not None for result in results)
    request_starts: deque[float] = deque()

    def emit_progress(event: str) -> None:
        if on_progress is None:
            return
        now = loop.time()
        while request_starts and now - request_starts[0] > 10.0:
            request_starts.popleft()
        window = max(1.0, min(10.0, now - started))
        elapsed = now - started
        newly_completed = completed_count - initial_completed
        remaining = max(0, total_valid - completed_count)
        eta_seconds = (
            remaining * elapsed / newly_completed
            if newly_completed >= 3 and remaining > 0 and elapsed > 0
            else None
        )
        on_progress(
            ProgressSnapshot(
                event=event,
                completed=completed_count,
                total=total_valid,
                active_requests=active_requests,
                status_counts=dict(status_counts),
                error_count=error_count,
                requests_per_second=len(request_starts) / window,
                elapsed_seconds=elapsed,
                queued_requests=max(0, total_valid - completed_count - active_urls),
                active_urls=active_urls,
                failed_requests=error_count,
                eta_seconds=eta_seconds,
            )
        )

    def mark_request_start() -> None:
        nonlocal active_requests
        active_requests += 1
        request_starts.append(loop.time())
        emit_progress("request_started")

    def mark_request_end() -> None:
        nonlocal active_requests
        active_requests = max(0, active_requests - 1)
        emit_progress("request_finished")

    if not valid_entries:
        return ScanReport(
            results=results,
            valid_count=total_valid,
            completed_count=completed_count,
            duplicates_found=duplicates_found,
            duplicates_skipped=duplicates_skipped,
            elapsed_seconds=loop.time() - started,
            truncated_count=truncated_count,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
        )

    queue: asyncio.Queue[InputEntry | None] = asyncio.Queue(maxsize=max(1, config.concurrency * 2))
    global_rate_limiter = RequestRateLimiter(config.requests_per_second)
    pause_controller = RequestPauseController(config.pause_every, config.pause_seconds)
    host_limits: dict[str, asyncio.Semaphore] = {}
    host_states: dict[str, HostState] = {}
    worker_tasks: list[asyncio.Task[None]] = []
    producer_task: asyncio.Task[None] | None = None
    finish_task: asyncio.Task[None] | None = None
    interrupted = False
    duration_exceeded = False

    connector_args: dict[str, object] = {
        "limit": config.concurrency,
        "limit_per_host": config.per_host_concurrency,
    }
    if not config.verify_tls:
        connector_args["ssl"] = False

    async def produce() -> None:
        for target in valid_entries:
            await queue.put(target)
        for _ in worker_tasks:
            await queue.put(None)

    async def worker(session: aiohttp.ClientSession) -> None:
        nonlocal completed_count, error_count, active_urls
        while True:
            item = await queue.get()
            try:
                if item is None:
                    return
                active_urls += 1
                emit_progress("url_started")
                completed_result = False
                try:
                    result = await _scan_one(
                        item,
                        session,
                        config,
                        global_rate_limiter,
                        host_limits,
                        host_states,
                        pause_controller,
                        on_request_start=mark_request_start,
                        on_request_end=mark_request_end,
                    )
                    results[item.index] = result
                    completed_count += 1
                    completed_result = True
                    if result.status_code is not None:
                        status_counts[result.status_code] += 1
                    if result.error_type is not None:
                        error_count += 1
                    if on_result is not None:
                        on_result(
                            result,
                            completed_count,
                            total_valid,
                            loop.time() - started,
                        )
                finally:
                    active_urls = max(0, active_urls - 1)
                    emit_progress("result_completed" if completed_result else "url_cancelled")
            finally:
                queue.task_done()

    async def finish_workers() -> None:
        assert producer_task is not None
        await producer_task
        await queue.join()
        await asyncio.gather(*worker_tasks)

    async def cancel_workers() -> None:
        tasks: list[asyncio.Task[object]] = []
        if producer_task is not None:
            producer_task.cancel()
            tasks.append(producer_task)
        for task in worker_tasks:
            task.cancel()
            tasks.append(task)
        if finish_task is not None:
            finish_task.cancel()
            tasks.append(finish_task)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    worker_count = min(config.concurrency, len(valid_entries))
    timeout = aiohttp.ClientTimeout(total=config.timeout)
    session_headers = {
        "User-Agent": f"HTTP-Status-Mapper/{__version__}",
        "Accept": config.accept_header,
    }
    session_options: dict[str, object] = {}
    if config.max_header_size is not None:
        session_options["max_line_size"] = config.max_header_size
        session_options["max_field_size"] = config.max_header_size

    emit_progress("scan_started")
    try:
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(**connector_args),
            timeout=timeout,
            headers=session_headers,
            trace_configs=[_make_trace_config()] if config.record_timings else [],
            cookie_jar=aiohttp.DummyCookieJar(),
            raise_for_status=False,
            trust_env=False,
            **session_options,
        ) as session:
            worker_tasks = [asyncio.create_task(worker(session)) for _ in range(worker_count)]
            producer_task = asyncio.create_task(produce())
            finish_task = asyncio.create_task(finish_workers())
            if config.max_duration is None:
                await finish_task
            else:
                remaining = max(0.0, config.max_duration - (loop.time() - started))
                try:
                    await asyncio.wait_for(finish_task, timeout=remaining)
                except asyncio.TimeoutError:
                    duration_exceeded = True
                    LOGGER.warning(
                        "maximum_scan_duration_reached",
                        extra={"event": "maximum_scan_duration_reached"},
                    )
                    await cancel_workers()
    except asyncio.CancelledError:
        interrupted = True
        await cancel_workers()

    emit_progress("scan_finished")
    return ScanReport(
        results=results,
        valid_count=total_valid,
        completed_count=completed_count,
        duplicates_found=duplicates_found,
        duplicates_skipped=duplicates_skipped,
        elapsed_seconds=loop.time() - started,
        interrupted=interrupted,
        duration_exceeded=duration_exceeded,
        truncated_count=truncated_count,
        started_at=started_at,
        finished_at=datetime.now(timezone.utc),
    )
