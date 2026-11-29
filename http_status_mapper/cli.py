"""Command-line interface for HTTP Status Mapper."""

from __future__ import annotations

import argparse
import asyncio
import errno
import json
import math
import os
import re
import signal
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import unquote, urlsplit

from . import __version__
from .checkpoint import CheckpointError, load_checkpoint, save_checkpoint
from .comparison import compare_with_json, write_comparison_csv, write_comparison_json
from .config import PROFILE_SETTINGS, ConfigFileError, load_toml_config
from .exporters import load_exporter, validate_exporter_options
from .html_report import write_html_report
from .i18n import translate
from .input import InputFileError, batch_from_url, load_input, load_stream, normalize_hostname
from .logging_utils import configure_logging
from .markdown_report import write_markdown_summary
from .models import (
    InputBatch,
    InputEntry,
    ProgressSnapshot,
    ScanConfig,
    ScanReport,
    ScanResult,
    StatusRule,
)
from .notifications import send_webhook
from .output import (
    FIELDNAMES,
    REPORT_SCHEMA_VERSION,
    CsvStreamWriter,
    JsonlStreamWriter,
    write_csv,
    write_full_report_json,
    write_json,
    write_sha256,
)
from .policy import parse_status_expressions, scope_violation
from .redaction import redact_text, redact_url, redact_values
from .reporting import build_summary, filter_results
from .scanner import scan_entries
from .trends import build_trends, load_history_reports, write_trends_json

MAX_CONCURRENCY = 1000
MAX_RETRIES = 100
MAX_REDIRECTS = 100
MAX_THROTTLE_AFTER = 100
MAX_URLS = 1_000_000
LARGE_HOST_WARNING_THRESHOLD = 100
MAX_DELAY_SECONDS = 86400.0
MAX_REQUESTS_PER_SECOND = 1_000_000.0
STATUS_CLASSES = ("1xx", "2xx", "3xx", "4xx", "5xx", "other")
RESPONSE_HEADER_CHOICES = ("content-type", "content-length", "location", "server")
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _run_with_legacy_sigint(coroutine: Any) -> Any:
    """Run a coroutine with asyncio.Runner-style SIGINT cancellation on Python 3.10."""

    async def cancel_on_interrupt() -> Any:
        task = asyncio.current_task()
        if task is None:
            return await coroutine
        loop = asyncio.get_running_loop()
        try:
            previous_handler = signal.getsignal(signal.SIGINT)
            interrupted = False

            def handle_sigint(signum: int, frame: Any) -> None:
                nonlocal interrupted
                if interrupted:
                    signal.default_int_handler(signum, frame)
                    return
                interrupted = True
                loop.call_soon_threadsafe(task.cancel)

            signal.signal(signal.SIGINT, handle_sigint)
        except ValueError:
            return await coroutine

        try:
            return await coroutine
        finally:
            signal.signal(signal.SIGINT, previous_handler)

    return asyncio.run(cancel_on_interrupt())


def _run_async(coroutine: Any) -> Any:
    """Run a coroutine and preserve graceful Ctrl+C handling on supported Python versions."""
    if sys.version_info < (3, 11):
        return _run_with_legacy_sigint(coroutine)
    return asyncio.run(coroutine)


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= MAX_CONCURRENCY:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_CONCURRENCY}")
    return number


def _retries_value(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 0 <= number <= MAX_RETRIES:
        raise argparse.ArgumentTypeError(f"must be between 0 and {MAX_RETRIES}")
    return number


def _redirects_value(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= MAX_REDIRECTS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_REDIRECTS}")
    return number


def _max_urls_value(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= MAX_URLS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_URLS}")
    return number


def _throttle_after_value(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= MAX_THROTTLE_AFTER:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_THROTTLE_AFTER}")
    return number


def _finite_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(number):
        raise argparse.ArgumentTypeError("must be a finite number")
    return number


def _nonnegative_float(value: str) -> float:
    number = _finite_float(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return number


def _duration(value: str, *, allow_zero: bool) -> float:
    number = _nonnegative_float(value)
    if number == 0 and not allow_zero:
        raise argparse.ArgumentTypeError("must be greater than zero")
    if number > MAX_DELAY_SECONDS:
        raise argparse.ArgumentTypeError(f"must not exceed {MAX_DELAY_SECONDS:g} seconds")
    return number


def _positive_duration(value: str) -> float:
    return _duration(value, allow_zero=False)


def _nonnegative_duration(value: str) -> float:
    return _duration(value, allow_zero=True)


def _rate_value(value: str) -> float:
    number = _nonnegative_float(value)
    if number > MAX_REQUESTS_PER_SECOND:
        raise argparse.ArgumentTypeError(
            f"must not exceed {MAX_REQUESTS_PER_SECOND:g} requests per second"
        )
    if number:
        interval = 1.0 / number
        minimum_rate = 1.0 / MAX_DELAY_SECONDS
        if not math.isfinite(interval) or interval > MAX_DELAY_SECONDS:
            raise argparse.ArgumentTypeError(
                f"must be 0 or at least {minimum_rate:.8g} requests per second"
            )
    return number


def _status_codes(value: str) -> tuple[int, ...]:
    try:
        codes = tuple(int(part.strip()) for part in value.split(","))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use comma-separated HTTP status codes") from exc
    if not codes or any(code < 100 or code > 599 for code in codes):
        raise argparse.ArgumentTypeError("status codes must be between 100 and 599")
    return codes


def _throttle_factor(value: str) -> float:
    number = _finite_float(value)
    if not 0.01 <= number <= 0.99:
        raise argparse.ArgumentTypeError("must be between 0.01 and 0.99")
    return number


def _status_expression(value: str) -> str:
    try:
        parse_status_expressions([value])
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return value


def _scope_host(value: str) -> str:
    pattern = value.strip().casefold()
    wildcard = pattern.startswith("*.")
    host = normalize_hostname(pattern[2:] if wildcard else pattern)
    if host is None or "/" in pattern or "://" in pattern:
        raise argparse.ArgumentTypeError("use a hostname such as example.com or *.example.com")
    return f"*.{host}" if wildcard else host


def _scope_path(value: str) -> str:
    if not value.startswith("/") or any(ord(char) < 0x20 for char in value):
        raise argparse.ArgumentTypeError("excluded paths must begin with / and contain no controls")
    return value


def _header_size(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer number of bytes") from exc
    if not 1 <= number <= 1_048_576:
        raise argparse.ArgumentTypeError("must be between 1 and 1048576 bytes")
    return number


def _page_size(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= 1000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000 rows")
    return number


def _pause_every(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if not 1 <= number <= 1_000_000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000000 requests")
    return number


def _result_column(value: str) -> str:
    if value not in FIELDNAMES:
        raise argparse.ArgumentTypeError(
            f"unknown result field {value!r}; choose from {', '.join(FIELDNAMES)}"
        )
    return value


def _retention_days(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer number of days") from exc
    if not 1 <= number <= 36500:
        raise argparse.ArgumentTypeError("must be between 1 and 36500 days")
    return number


def _nonnegative_days(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer number of days") from exc
    if not 0 <= number <= 3650:
        raise argparse.ArgumentTypeError("must be between 0 and 3650 days")
    return number


def _project_label(value: str) -> str:
    if not value.strip() or len(value) > 256 or any(ord(char) < 0x20 for char in value):
        raise argparse.ArgumentTypeError(
            "label must be non-empty, at most 256 characters, and contain no controls"
        )
    return value.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http-status-mapper",
        description=(
            "Map HTTP response statuses for URLs you own or are explicitly authorized to test."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-i", "--input", metavar="FILE", help="text or CSV input file")
    source.add_argument("--url", metavar="URL", help="scan one URL")
    source.add_argument("--stdin", action="store_true", help="read URL lines from standard input")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="interactive beginner setup for missing inputs/outputs",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="omit the startup title and social links (notice remains)",
    )
    parser.add_argument(
        "--input-format",
        choices=("text", "csv"),
        default="text",
        help="format of --input or --stdin",
    )
    parser.add_argument(
        "--url-column", default="url", metavar="NAME", help="URL column name for CSV input"
    )
    parser.add_argument(
        "--check-input",
        action="store_true",
        help="validate and preview input without sending requests",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show validated input statistics and request configuration; send no requests",
    )
    parser.add_argument(
        "--max-urls",
        type=_max_urls_value,
        metavar="N",
        help=f"scan at most N entries (1-{MAX_URLS})",
    )
    parser.add_argument("--config", metavar="PATH", help="optional TOML configuration file")
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILE_SETTINGS),
        default="balanced",
        help="scan profile (command-line settings override profile values)",
    )
    parser.add_argument(
        "--show-config",
        action="store_true",
        help="show effective settings with secrets redacted and exit",
    )
    parser.add_argument(
        "--normalize-hostnames",
        action="store_true",
        help="normalize host case, IDNs, and trailing dots before requests/deduplication",
    )
    parser.add_argument(
        "--strip-fragments",
        action="store_true",
        help="remove URL fragments before requests and duplicate comparison",
    )

    parser.add_argument(
        "--csv-output", "--csv", dest="csv_output", metavar="PATH", help="write results to CSV"
    )
    parser.add_argument(
        "--json-output", "--json", dest="json_output", metavar="PATH", help="write results to JSON"
    )
    parser.add_argument(
        "--json-format",
        choices=("pretty", "compact"),
        default="pretty",
        help="format for standalone JSON and report JSON output",
    )
    parser.add_argument(
        "--column",
        "--columns",
        dest="columns",
        action="append",
        type=_result_column,
        metavar="FIELD",
        help="select and order exported result fields; repeat for each field (default: all)",
    )
    parser.add_argument(
        "--markdown-output", metavar="PATH", help="write a URL-free GitHub issue/PR summary"
    )
    parser.add_argument(
        "--exporter",
        metavar="NAME",
        help="explicitly enable an installed report exporter entry point",
    )
    parser.add_argument(
        "--exporter-output", metavar="PATH", help="output path passed to --exporter"
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="allow replacing existing report files and SHA-256 sidecars",
    )
    parser.add_argument(
        "--html-report", metavar="PATH", help="write a self-contained searchable HTML report"
    )
    parser.add_argument(
        "--html-theme",
        choices=("dark", "light"),
        default="dark",
        help="theme for the optional HTML report",
    )
    parser.add_argument(
        "--html-page-size",
        type=_page_size,
        default=100,
        metavar="N",
        help="HTML result rows rendered per page (1-1000)",
    )
    parser.add_argument(
        "--report-json", metavar="PATH", help="write JSON with results, summary, and run metadata"
    )
    parser.add_argument(
        "--jsonl-output",
        "--jsonl",
        dest="jsonl_output",
        metavar="PATH",
        help="stream JSON Lines results plus a summary record",
    )
    parser.add_argument(
        "--compare", metavar="JSON", help="compare results with a previous JSON report"
    )
    parser.add_argument(
        "--history-json",
        action="append",
        default=[],
        metavar="JSON",
        help="add a local report to historical trend analysis; repeat for multiple runs",
    )
    parser.add_argument(
        "--trend-json", metavar="PATH", help="write historical status/timing trend data as JSON"
    )
    parser.add_argument(
        "--comparison-json", metavar="PATH", help="write JSON scan-comparison results"
    )
    parser.add_argument(
        "--comparison-csv", metavar="PATH", help="write CSV scan-comparison results"
    )

    parser.add_argument(
        "-c",
        "--concurrency",
        type=_positive_int,
        default=10,
        metavar="N",
        help=f"global workers (1-{MAX_CONCURRENCY})",
    )
    parser.add_argument(
        "--per-host-concurrency",
        type=_positive_int,
        default=2,
        metavar="N",
        help=f"simultaneous requests per hostname (1-{MAX_CONCURRENCY})",
    )
    parser.add_argument(
        "--requests-per-second",
        type=_rate_value,
        default=5.0,
        metavar="N",
        help="global request-start rate; 0 disables pacing",
    )
    parser.add_argument(
        "--per-host-requests-per-second",
        type=_rate_value,
        default=2.0,
        metavar="N",
        help="request-start rate per hostname; 0 disables host pacing",
    )
    parser.add_argument(
        "--request-delay",
        type=_nonnegative_duration,
        default=0.0,
        metavar="SECONDS",
        help="additional fixed delay before every HTTP hop",
    )
    parser.add_argument(
        "--pause-every",
        type=_pause_every,
        metavar="N",
        help="optionally pause before the next request after every N HTTP hop/retry starts",
    )
    parser.add_argument(
        "--pause-seconds",
        type=_positive_duration,
        default=1.0,
        metavar="SECONDS",
        help="cooldown used with --pause-every (disabled unless that option is set)",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_duration,
        default=10.0,
        metavar="SECONDS",
        help=f"timeout per HTTP hop (max {MAX_DELAY_SECONDS:g}s)",
    )
    parser.add_argument(
        "--max-duration",
        "--max-scan-duration",
        type=_positive_duration,
        metavar="SECONDS",
        help="stop gracefully after this scan duration",
    )
    parser.add_argument(
        "--retries",
        "--max-total-retries",
        dest="retries",
        type=_retries_value,
        default=2,
        metavar="N",
        help=f"maximum total retries per URL after its initial attempt (0-{MAX_RETRIES})",
    )
    parser.add_argument(
        "--backoff",
        type=_nonnegative_duration,
        default=0.5,
        metavar="SECONDS",
        help="base exponential retry delay",
    )
    parser.add_argument(
        "--max-backoff",
        type=_positive_duration,
        default=30.0,
        metavar="SECONDS",
        help="cap for exponential and Retry-After delays",
    )
    parser.add_argument(
        "--retry-http-errors", action="store_true", help="also retry HTTP 429 and 5xx responses"
    )
    parser.add_argument(
        "--no-redirects",
        action="store_true",
        help="record the first 3xx response without following it",
    )
    parser.add_argument(
        "--max-redirects",
        "--max-redirect-hops",
        type=_redirects_value,
        default=10,
        metavar="N",
        help=f"follow at most N redirects per URL (1-{MAX_REDIRECTS})",
    )
    parser.add_argument(
        "--record-redirect-hops",
        action="store_true",
        help="include each observed redirect status and redacted destination in results",
    )
    parser.add_argument(
        "--no-verify-tls",
        action="store_true",
        help="disable TLS verification; prints an insecure-connection warning",
    )
    parser.add_argument(
        "--method",
        choices=("GET", "HEAD"),
        default="GET",
        help="HTTP method; GET is the documented default",
    )
    parser.add_argument(
        "--head-fallback", action="store_true", help="retry a rejected HEAD (405/501) with GET"
    )
    parser.add_argument(
        "--accept",
        dest="accept_header",
        default="*/*",
        metavar="VALUE",
        help="request Accept header",
    )
    parser.add_argument(
        "--max-header-size",
        type=_header_size,
        metavar="BYTES",
        help="maximum response header line/field size; aiohttp defaults apply when omitted",
    )
    parser.add_argument(
        "--record-timings",
        action="store_true",
        help="record aiohttp DNS, connection-setup, and time-to-first-byte spans when available",
    )
    parser.add_argument(
        "--check-cert-expiry",
        action="store_true",
        help="record public TLS certificate expiry when available",
    )
    parser.add_argument(
        "--cert-warning-days",
        type=_nonnegative_days,
        default=30,
        metavar="DAYS",
        help="warn when a certificate expires within this many days",
    )

    parser.add_argument(
        "--allow-host",
        action="append",
        type=_scope_host,
        default=[],
        metavar="HOST",
        help="allow only this hostname (repeatable; *.example.com matches subdomains)",
    )
    parser.add_argument(
        "--exclude-host",
        action="append",
        type=_scope_host,
        default=[],
        metavar="HOST",
        help="exclude this hostname or wildcard subdomains",
    )
    parser.add_argument(
        "--exclude-path",
        action="append",
        type=_scope_path,
        default=[],
        metavar="GLOB",
        help="exclude matching URL paths (fnmatch syntax; repeatable)",
    )

    parser.add_argument("--user-agent", metavar="VALUE", help="custom User-Agent header")
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="add a request header; repeatable; values are never logged or exported",
    )
    parser.add_argument(
        "--proxy",
        metavar="URL",
        help="optional HTTP(S) proxy URL; proxy credentials are never logged or exported",
    )
    parser.add_argument(
        "--record-header",
        action="append",
        choices=RESPONSE_HEADER_CHOICES,
        default=[],
        metavar="NAME",
        help="record a selected response header; repeatable",
    )

    parser.add_argument(
        "--deduplicate",
        action="store_true",
        help="skip exact duplicate URL lines, retaining the first",
    )
    parser.add_argument(
        "--status-code",
        "--status",
        action="append",
        type=_status_codes,
        default=[],
        metavar="CODE[,CODE]",
    )
    parser.add_argument(
        "--status-class", action="append", choices=STATUS_CLASSES, default=[], metavar="CLASS"
    )
    parser.add_argument(
        "--only-redirects",
        action="store_true",
        help="display only rows with followed redirects or a 3xx response",
    )
    parser.add_argument(
        "--only-errors",
        action="store_true",
        help="display request/redirect errors and HTTP 4xx/5xx rows",
    )
    parser.add_argument(
        "--only-slow", action="store_true", help="display responses at or above --slow-threshold-ms"
    )
    parser.add_argument(
        "--slow-threshold-ms",
        type=_nonnegative_float,
        default=1000.0,
        metavar="MS",
        help="threshold used by --only-slow",
    )
    parser.add_argument(
        "--sort-by", choices=("url", "status", "response-time"), help="sort terminal display only"
    )
    parser.add_argument(
        "--expect-status",
        action="append",
        type=_status_expression,
        default=[],
        metavar="CODE[,RANGE]",
        help="expected response codes/ranges; repeatable",
    )
    parser.add_argument(
        "--fail-on-status",
        action="append",
        type=_status_codes,
        default=[],
        metavar="CODE[,CODE]",
        help="exit nonzero if any selected status is found",
    )
    parser.add_argument(
        "--fail-on-status-class",
        action="append",
        choices=STATUS_CLASSES,
        default=[],
        metavar="CLASS",
        help="exit nonzero if any selected status class is found",
    )
    parser.add_argument(
        "--fail-on-unexpected",
        action="store_true",
        help="exit nonzero for responses outside configured expected-status policy",
    )
    parser.add_argument(
        "--omit-field",
        action="append",
        choices=(
            "final-url",
            "response-headers",
            "normalized-url",
            "http-version",
            "warnings",
            "certificate",
            "redirect-hops",
            "timings",
        ),
        default=[],
        metavar="FIELD",
        help="suppress optional field values in saved reports (schema remains stable)",
    )
    parser.add_argument(
        "--hide-url-results", action="store_true", help="suppress individual terminal URL rows"
    )
    parser.add_argument(
        "--plain-text",
        action="store_true",
        help="plain log-friendly output without banner or color",
    )
    parser.add_argument(
        "--locale",
        choices=("en", "hi"),
        default="en",
        help="optional terminal-message language (machine-readable fields remain English)",
    )
    parser.add_argument(
        "--compact-summary",
        action="store_true",
        help="print a one-line summary suitable for issue trackers",
    )
    parser.add_argument(
        "--project-label",
        type=_project_label,
        metavar="TEXT",
        help="optional project or change-ticket label",
    )
    parser.add_argument(
        "--webhook", metavar="URL", help="POST a summary-only JSON payload after scanning"
    )
    parser.add_argument(
        "--webhook-timeout",
        type=_positive_duration,
        default=5.0,
        metavar="SECONDS",
        help="webhook delivery timeout",
    )
    parser.add_argument(
        "--retention-days",
        type=_retention_days,
        metavar="DAYS",
        help="age threshold used only with --prune-reports",
    )
    parser.add_argument(
        "--prune-reports", metavar="DIR", help="remove old CSV/JSON/JSONL/HTML files in a directory"
    )
    parser.add_argument(
        "--confirm-prune", action="store_true", help="explicitly confirm report deletion"
    )

    parser.add_argument(
        "--checkpoint",
        metavar="PATH",
        help="periodically save completed results to a private JSON checkpoint",
    )
    parser.add_argument(
        "--checkpoint-every",
        type=_positive_int,
        default=25,
        metavar="N",
        help="save after every N newly completed URLs",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="resume from --checkpoint, requiring matching input and request settings",
    )

    parser.add_argument(
        "--rate-limit-action",
        choices=("reduce", "stop", "ignore"),
        default="reduce",
        help="response to repeated HTTP 429/503 from one hostname",
    )
    parser.add_argument(
        "--throttle-after",
        type=_throttle_after_value,
        default=2,
        metavar="N",
        help=f"consecutive 429/503 responses before adaptive action (1-{MAX_THROTTLE_AFTER})",
    )
    parser.add_argument(
        "--throttle-factor",
        type=_throttle_factor,
        default=0.5,
        metavar="FACTOR",
        help="multiply the per-host rate by this factor when reducing",
    )
    parser.add_argument(
        "--connection-failure-threshold",
        type=_positive_int,
        default=3,
        metavar="N",
        help="consecutive DNS/connection failures before host-level protection (1-1000)",
    )
    parser.add_argument(
        "--connection-failure-action",
        choices=("pause", "stop"),
        default="pause",
        help="pause or stop a host after the failure threshold",
    )
    parser.add_argument(
        "--connection-failure-pause",
        type=_positive_duration,
        default=10.0,
        metavar="SECONDS",
        help="host cooldown used by --connection-failure-action pause",
    )
    parser.add_argument(
        "--log-level",
        choices=("off", "error", "warning", "info", "debug"),
        default="warning",
        help="structured JSON log verbosity",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="suppress progress and per-result terminal lines"
    )
    parser.add_argument("--no-color", action="store_true", help="disable terminal colors")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


class Terminal:
    """Dependency-free colored terminal output, respecting NO_COLOR and dumb terminals."""

    def __init__(
        self, *, no_color: bool = False, plain_text: bool = False, locale: str = "en"
    ) -> None:
        self.locale = locale
        disabled = (
            no_color
            or plain_text
            or "NO_COLOR" in os.environ
            or os.environ.get("TERM", "").lower() == "dumb"
        )
        self.interactive = bool(getattr(sys.stdout, "isatty", lambda: False)()) and not plain_text
        self.stdout_color = not disabled and bool(getattr(sys.stdout, "isatty", lambda: False)())
        self.stderr_color = not disabled and bool(getattr(sys.stderr, "isatty", lambda: False)())

    def style(self, text: str, code: str, *, error: bool = False) -> str:
        enabled = self.stderr_color if error else self.stdout_color
        return f"\033[{code}m{text}\033[0m" if enabled else text

    def print_banner(self, *, no_banner: bool = False) -> None:
        if not no_banner:
            print(self.style("HTTP STATUS MAPPER", "1;36"))
            print()
            print("GitHub:    https://github.com/mrdineshpathro")
            print("Instagram: https://www.instagram.com/mr_dineshpatro")
            print("Support:   https://buymeacoffee.com/mrdineshpathro")
            print()
        print(
            self.style(translate("authorization_notice", self.locale), "1;33"),
            flush=True,
        )

    def print_error(self, message: str) -> None:
        prefix = translate("error_prefix", self.locale)
        print(self.style(f"{prefix} {redact_text(message)}", "31", error=True), file=sys.stderr)

    def print_warning(self, message: str) -> None:
        prefix = translate("warning_prefix", self.locale)
        print(self.style(f"{prefix} {redact_text(message)}", "33", error=True), file=sys.stderr)

    def print_progress(
        self,
        completed: int,
        total: int,
        elapsed: float,
        eta: float | None,
        *,
        queued: int = 0,
        active: int = 0,
        failed: int = 0,
    ) -> None:
        line = translate(
            "progress",
            self.locale,
            completed=completed,
            total=total,
            queued=queued,
            active=active,
            failed=failed,
            elapsed=elapsed,
        )
        if eta is not None:
            line += translate("eta", self.locale, eta=eta)
        print(line)

    def print_dashboard(self, snapshot: ProgressSnapshot) -> None:
        status_text = (
            ", ".join(f"{code}:{count}" for code, count in sorted(snapshot.status_counts.items()))
            or "none"
        )
        line = translate(
            "dashboard",
            self.locale,
            completed=snapshot.completed,
            total=snapshot.total,
            queued=snapshot.queued_requests,
            active_urls=snapshot.active_urls,
            active_requests=snapshot.active_requests,
            failed=snapshot.failed_requests,
            statuses=status_text,
            rate=snapshot.requests_per_second,
            elapsed=snapshot.elapsed_seconds,
        )
        if snapshot.eta_seconds is not None:
            line += translate("eta", self.locale, eta=snapshot.eta_seconds)
        print("\r" + line, end="", flush=True)

    def print_progress_snapshot(self, snapshot: ProgressSnapshot) -> None:
        if snapshot.event not in {"result_completed", "scan_finished"}:
            return
        self.print_progress(
            snapshot.completed,
            snapshot.total,
            snapshot.elapsed_seconds,
            snapshot.eta_seconds,
            queued=snapshot.queued_requests,
            active=snapshot.active_urls,
            failed=snapshot.failed_requests,
        )

    @staticmethod
    def end_dashboard() -> None:
        print(flush=True)

    def print_result(self, result: ScanResult, displayed: int, total: int) -> None:
        if result.status_code is not None:
            status = result.status_code
            color = (
                "32"
                if 200 <= status < 300
                else "36"
                if 300 <= status < 400
                else "33"
                if status < 500
                else "31"
            )
            outcome = self.style(translate("http_response", self.locale, status=status), color)
            timing = (
                f"{result.response_time_ms:.1f} ms"
                if result.response_time_ms is not None
                else "n/a"
            )
            status_class = f"{status // 100}xx" if 100 <= status <= 599 else "other"
            policy_label = translate(
                "expected"
                if result.expected is True
                else "unexpected"
                if result.expected is False
                else "unassessed",
                self.locale,
            )
            line = (
                f"[{displayed}/{total}] {outcome} ({status_class}, {policy_label}) | {timing} | "
                f"{result.request_method} {result.http_version or ''} | redirects={result.redirect_count} | "
                f"{result.original_url}"
            )
            if result.error_type is not None:
                line += (
                    f" | {result.error_type.upper()}: {redact_text(result.error or 'no details')}"
                )
            if result.final_url and result.final_url != result.original_url:
                line += f" -> {result.final_url}"
        else:
            error_type = (result.error_type or "error").upper()
            timing = (
                f"{result.response_time_ms:.1f} ms"
                if result.response_time_ms is not None
                else "n/a"
            )
            line = (
                f"[{displayed}/{total}] {self.style(error_type, '31')} | {timing} | "
                f"{result.original_url} | {redact_text(result.error or 'no details')}"
            )
        if result.warnings:
            warning_label = translate("warning_label", self.locale)
            line += f" | {warning_label}: " + "; ".join(
                redact_text(item) for item in result.warnings
            )
        if result.certificate_expires_at:
            line += f" | certificate expires {result.certificate_expires_at}"
        print(line)
        for position, hop in enumerate(result.redirect_hops, start=1):
            flags = ""
            if hop.cross_host:
                flags += translate("cross_host_flag", self.locale)
            if hop.loop_detected:
                flags += translate("loop_flag", self.locale)
            print(
                "  "
                + translate(
                    "redirect_hop",
                    self.locale,
                    number=position,
                    status=hop.status_code,
                    destination=hop.destination_url or "(missing Location)",
                    flags=flags,
                )
            )


def _explicit_destinations(parser: argparse.ArgumentParser, raw_args: Sequence[str]) -> set[str]:
    explicit: set[str] = set()
    for action in parser._actions:
        for option in action.option_strings:
            if any(token == option or token.startswith(f"{option}=") for token in raw_args):
                explicit.add(action.dest)
    return explicit


def _apply_cli_config(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    raw_args: Sequence[str],
) -> None:
    """Resolve built-in profile < TOML < explicitly supplied CLI options."""
    explicit = _explicit_destinations(parser, raw_args)
    args._cli_explicit = explicit
    config_values = load_toml_config(args.config) if args.config else {}
    requested_profile = args.profile if "profile" in explicit else config_values.get("profile")
    profile = requested_profile or "balanced"
    if profile not in PROFILE_SETTINGS:
        raise ConfigFileError("profile must be gentle, balanced, or custom")
    args.profile = profile
    for destination, value in PROFILE_SETTINGS[profile].items():
        if destination not in explicit:
            setattr(args, destination, value)

    action_by_dest = {action.dest: action for action in parser._actions}
    status_rules_value = config_values.pop("status_rules", [])
    for destination, value in config_values.items():
        if destination == "profile" or destination in explicit:
            continue
        if destination == "follow_redirects":
            if "no_redirects" in explicit:
                continue
            if not isinstance(value, bool):
                raise ConfigFileError("[scan].follow_redirects must be true or false")
            setattr(args, "no_redirects", not value)
            continue
        if destination == "verify_tls":
            if "no_verify_tls" in explicit:
                continue
            if not isinstance(value, bool):
                raise ConfigFileError("[scan].verify_tls must be true or false")
            setattr(args, "no_verify_tls", not value)
            continue
        action = action_by_dest.get(destination)
        if action is None:
            raise ConfigFileError(f"unsupported configuration setting {destination!r}")
        if isinstance(action, argparse._AppendAction):
            if not isinstance(value, list):
                raise ConfigFileError(f"configuration setting {destination!r} must be an array")
            converted = []
            for item in value:
                raw = str(item)
                if action.type is not None:
                    try:
                        item = action.type(raw)
                    except (argparse.ArgumentTypeError, ValueError) as exc:
                        raise ConfigFileError(f"invalid value for {destination}: {exc}") from exc
                if action.choices is not None and item not in action.choices:
                    raise ConfigFileError(
                        f"invalid value {item!r} for {destination}; choose from {action.choices}"
                    )
                converted.append(item)
            value = converted
        elif action.type is not None:
            try:
                value = action.type(str(value))
            except (argparse.ArgumentTypeError, ValueError) as exc:
                raise ConfigFileError(f"invalid value for {destination}: {exc}") from exc
        elif action.choices is not None and value not in action.choices:
            raise ConfigFileError(
                f"invalid value {value!r} for {destination}; choose from {action.choices}"
            )
        if isinstance(
            action, (argparse._StoreTrueAction, argparse._StoreFalseAction)
        ) and not isinstance(value, bool):
            raise ConfigFileError(f"configuration setting {destination!r} must be true or false")
        setattr(args, destination, value)

    if status_rules_value:
        if "status_rules" in explicit:
            return
        if not isinstance(status_rules_value, list):
            raise ConfigFileError("[status_policy].rules must be an array of tables")
        rules: list[StatusRule] = []
        for index, item in enumerate(status_rules_value, start=1):
            if not isinstance(item, dict):
                raise ConfigFileError(f"status rule {index} must be a table")
            unknown = set(item) - {"host", "path", "statuses"}
            if unknown:
                raise ConfigFileError(
                    f"status rule {index} has unknown keys: {', '.join(sorted(unknown))}"
                )
            statuses = item.get("statuses")
            if not isinstance(statuses, list) or not statuses:
                raise ConfigFileError(f"status rule {index} needs a non-empty statuses array")
            try:
                expressions = tuple(_status_expression(str(value)) for value in statuses)
                host = _scope_host(str(item["host"])) if item.get("host") is not None else None
                path = _scope_path(str(item["path"])) if item.get("path") is not None else None
            except argparse.ArgumentTypeError as exc:
                raise ConfigFileError(f"invalid status rule {index}: {exc}") from exc
            rules.append(StatusRule(statuses=expressions, host=host, path=path))
        args.status_rules = tuple(rules)
    else:
        args.status_rules = ()


def _validate_paths(
    input_path: Path | None,
    output_paths: Sequence[Path | None],
    additional_inputs: Sequence[Path] = (),
) -> None:
    resolved_inputs = {path.resolve() for path in additional_inputs}
    if input_path is not None:
        resolved_inputs.add(input_path.resolve())
    resolved: set[Path] = set()
    for path in output_paths:
        if path is None:
            continue
        destination = path.resolve()
        sidecar = destination.with_name(destination.name + ".sha256")
        for candidate in (destination, sidecar):
            if candidate in resolved_inputs:
                raise ValueError("an output/checksum path must not overwrite an input report")
            if candidate in resolved:
                raise ValueError("output, checksum, and checkpoint paths must all be different")
            resolved.add(candidate)


def _existing_output_conflicts(
    output_paths: Sequence[Path | None], *, checkpoint_path: Path | None
) -> list[Path]:
    """Return existing report/checksum paths that need explicit overwrite consent."""
    conflicts: list[Path] = []
    for path in output_paths:
        if path is None or (
            checkpoint_path is not None and path.resolve() == checkpoint_path.resolve()
        ):
            continue
        destination = path.expanduser()
        sidecar = destination.with_name(destination.name + ".sha256")
        for candidate in (destination, sidecar):
            if candidate.exists():
                conflicts.append(candidate)
    return conflicts


def _parse_request_headers(raw_headers: Sequence[str]) -> tuple[tuple[str, str], ...]:
    parsed: dict[str, tuple[str, str]] = {}
    for raw in raw_headers:
        if ":" not in raw:
            raise ValueError("request headers must use NAME:VALUE format")
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name or not _HEADER_NAME.fullmatch(name):
            raise ValueError("request header name is invalid")
        if any((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7F for char in value):
            raise ValueError("request header contains a prohibited control character")
        if name.casefold() == "user-agent":
            raise ValueError("use --user-agent to set the User-Agent header")
        if name.casefold() == "accept":
            raise ValueError("use --accept to set the Accept header")
        parsed[name.casefold()] = (name, value)
    return tuple(parsed.values())


def _validate_proxy(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError
        _ = parsed.port
        if any(char.isspace() or ord(char) < 0x20 for char in value):
            raise ValueError
    except ValueError as exc:
        raise ValueError("proxy must be a valid HTTP(S) proxy URL") from exc
    return value


def _validate_webhook(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.hostname:
            raise ValueError
        if parsed.username is not None or parsed.password is not None:
            raise ValueError
        _ = parsed.port
        if any(char.isspace() or ord(char) < 0x20 for char in value):
            raise ValueError
    except ValueError as exc:
        raise ValueError("webhook must be an HTTP(S) URL without embedded credentials") from exc
    return value


def _prompt_yes_no(prompt: str, default: bool = False) -> bool:
    suffix = "Y/n" if default else "y/N"
    answer = input(f"{prompt} [{suffix}]: ").strip().casefold()
    return default if not answer else answer in {"y", "yes"}


def _interactive_setup(args: argparse.Namespace) -> None:
    """Prompt only for missing source/output choices; CLI flags remain available."""
    if not (args.input or args.url or args.stdin):
        while True:
            choice = input("Input source: [1] text/CSV file  [2] one URL: ").strip()
            if choice in {"1", "2"}:
                break
            print("Choose 1 or 2.")
        if choice == "1":
            args.input = input("Input file path: ").strip()
            fmt = input("Input format [text/csv] (text): ").strip().casefold()
            if fmt:
                args.input_format = fmt
            if args.input_format == "csv":
                column = input("CSV URL column (url): ").strip()
                if column:
                    args.url_column = column
        else:
            args.url = input("URL to scan: ").strip()

    if args.stdin:
        print("Using standard input; specify output and deduplication options on the command line.")
        return

    if not args.check_input and not args.dry_run:
        if not args.csv_output:
            args.csv_output = input("CSV output path (blank for none): ").strip() or None
        if not args.json_output:
            args.json_output = input("JSON output path (blank for none): ").strip() or None
        if not args.html_report:
            args.html_report = input("HTML report path (blank for none): ").strip() or None
    if not args.deduplicate and _prompt_yes_no("Remove duplicate URLs?"):
        args.deduplicate = True


def _load_batch(args: argparse.Namespace) -> InputBatch:
    if args.url is not None:
        if args.input_format != "text":
            raise ValueError("--input-format applies to --input or --stdin, not --url")
        return batch_from_url(
            args.url,
            deduplicate=args.deduplicate,
            normalize_hostnames=args.normalize_hostnames,
            strip_fragments=args.strip_fragments,
        )
    if args.stdin:
        return load_stream(
            sys.stdin,
            input_format=args.input_format,
            url_column=args.url_column,
            deduplicate=args.deduplicate,
            normalize_hostnames=args.normalize_hostnames,
            strip_fragments=args.strip_fragments,
        )
    if args.input:
        return load_input(
            args.input,
            input_format=args.input_format,
            url_column=args.url_column,
            deduplicate=args.deduplicate,
            normalize_hostnames=args.normalize_hostnames,
            strip_fragments=args.strip_fragments,
        )
    raise ValueError("provide --input, --url, or --stdin (or use --interactive)")


def _build_config(args: argparse.Namespace) -> ScanConfig:
    headers = _parse_request_headers(args.header)
    proxy = _validate_proxy(args.proxy)
    _validate_webhook(args.webhook)
    user_agent = (
        args.user_agent if args.user_agent is not None else f"HTTP-Status-Mapper/{__version__}"
    )
    if not user_agent.strip() or any(ord(char) < 0x20 or ord(char) == 0x7F for char in user_agent):
        raise ValueError("User-Agent must be non-empty and contain no control characters")
    if not args.accept_header.strip() or any(
        (ord(char) < 0x20 and char != "\\t") or ord(char) == 0x7F for char in args.accept_header
    ):
        raise ValueError(
            "Accept header must be non-empty and contain no prohibited control characters"
        )
    expected_statuses = tuple(dict.fromkeys(args.expect_status))
    for expression in expected_statuses:
        parse_status_expressions([expression])
    return ScanConfig(
        concurrency=args.concurrency,
        per_host_concurrency=args.per_host_concurrency,
        requests_per_second=args.requests_per_second,
        per_host_requests_per_second=args.per_host_requests_per_second,
        request_delay=args.request_delay,
        timeout=args.timeout,
        retries=args.retries,
        backoff=args.backoff,
        max_backoff=args.max_backoff,
        retry_http_errors=args.retry_http_errors,
        follow_redirects=not args.no_redirects,
        max_redirects=args.max_redirects,
        verify_tls=not args.no_verify_tls,
        user_agent=user_agent,
        headers=headers,
        proxy=proxy,
        record_headers=tuple(dict.fromkeys(args.record_header)),
        max_duration=args.max_duration,
        pause_every=args.pause_every,
        pause_seconds=args.pause_seconds,
        connection_failure_threshold=args.connection_failure_threshold,
        connection_failure_action=args.connection_failure_action,
        connection_failure_pause=args.connection_failure_pause,
        record_redirect_hops=args.record_redirect_hops,
        record_timings=args.record_timings,
        rate_limit_action=args.rate_limit_action,
        throttle_after=args.throttle_after,
        throttle_factor=args.throttle_factor,
        method=args.method.upper(),
        head_fallback=args.head_fallback,
        accept_header=args.accept_header,
        allow_hosts=tuple(dict.fromkeys(args.allow_host)),
        exclude_hosts=tuple(dict.fromkeys(args.exclude_host)),
        exclude_paths=tuple(dict.fromkeys(args.exclude_path)),
        normalize_hostnames=args.normalize_hostnames,
        strip_fragments=args.strip_fragments,
        max_header_size=args.max_header_size,
        check_cert_expiry=args.check_cert_expiry,
        cert_warning_days=args.cert_warning_days,
        expected_statuses=expected_statuses,
        status_rules=tuple(args.status_rules),
        omit_fields=tuple(dict.fromkeys(args.omit_field)),
    )


def _request_secret_values(config: ScanConfig) -> tuple[str, ...]:
    values = [value for _, value in config.headers if value]
    if config.user_agent:
        values.append(config.user_agent)
    if config.proxy:
        try:
            proxy = urlsplit(config.proxy)
            values.extend(unquote(value) for value in (proxy.username, proxy.password) if value)
        except ValueError:
            pass
    return tuple(values)


def _print_input_preview(
    batch: InputBatch,
    entries: Sequence[InputEntry],
    truncated_count: int,
    config: ScanConfig,
) -> None:
    valid = sum(entry.is_valid for entry in entries)
    invalid = len(entries) - valid
    print(
        "Input preview: "
        f"valid={valid}, invalid={invalid}, duplicates={batch.duplicates_found} "
        f"(skipped={batch.duplicates_skipped}), truncated={truncated_count}."
    )
    preview_limit = 5
    secrets = _request_secret_values(config)
    print(f"  Candidate entries (showing up to {preview_limit}):")
    for entry in entries[:preview_limit]:
        scope_error = scope_violation(entry.request_url, config) if entry.is_valid else None
        label = "OUT OF SCOPE" if scope_error else "VALID" if entry.is_valid else "INVALID"
        display_url = redact_values(entry.original_url, secrets)
        print(f"    {label} line {entry.line_number}: {display_url}")
        if entry.normalized_url:
            safe_normalized = redact_values(entry.normalized_url, secrets)
            print(f"      normalized: {safe_normalized}")
        if scope_error:
            print(f"      {scope_error}")
        elif not entry.is_valid:
            print(f"      {redact_values(entry.validation_error or 'invalid URL', secrets)}")
        for warning in entry.quality_warnings:
            print(f"      WARNING: {redact_values(warning, secrets)}")
    if len(entries) > preview_limit:
        print(f"    ... {len(entries) - preview_limit} more candidate entries")

    if batch.duplicate_entries:
        print(f"  Duplicate entries (showing up to {preview_limit}):")
        for line_number, url in batch.duplicate_entries[:preview_limit]:
            safe_duplicate = redact_values(redact_url(url), secrets)
            print(f"    DUPLICATE line {line_number}: {safe_duplicate}")
        if batch.duplicates_found > len(batch.duplicate_entries):
            print(
                f"    ... {batch.duplicates_found - len(batch.duplicate_entries)} more duplicates"
            )
    elif not entries:
        print("  No URL entries found.")


def _effective_settings(args: argparse.Namespace, config: ScanConfig) -> dict[str, object]:
    return {
        "profile": args.profile,
        "precedence": "command line > TOML config > selected profile > built-in defaults",
        "input": {
            "format": args.input_format,
            "url_column": args.url_column,
            "deduplicate": args.deduplicate,
            "max_urls": args.max_urls,
        },
        "outputs": {
            "csv": bool(args.csv_output),
            "json": bool(args.json_output),
            "jsonl": bool(args.jsonl_output),
            "report_json": bool(args.report_json),
            "html": bool(args.html_report),
            "markdown": bool(args.markdown_output),
            "json_format": args.json_format,
            "columns": list(args.columns or FIELDNAMES),
            "html_theme": args.html_theme,
            "html_page_size": args.html_page_size,
            "checkpoint": bool(args.checkpoint),
            "checkpoint_every": args.checkpoint_every,
            "resume": args.resume,
            "comparison": bool(args.compare),
            "history_reports": len(args.history_json),
            "trend_json": bool(args.trend_json),
            "exporter": redact_text(args.exporter) if args.exporter else None,
            "overwrite": args.overwrite,
        },
        "method": config.method,
        "head_fallback": config.head_fallback,
        "accept": redact_values(config.accept_header, _request_secret_values(config)),
        "concurrency": config.concurrency,
        "per_host_concurrency": config.per_host_concurrency,
        "requests_per_second": config.requests_per_second,
        "per_host_requests_per_second": config.per_host_requests_per_second,
        "request_delay_seconds": config.request_delay,
        "timeout_seconds": config.timeout,
        "retries": config.retries,
        "backoff_seconds": config.backoff,
        "max_backoff_seconds": config.max_backoff,
        "retry_http_errors": config.retry_http_errors,
        "follow_redirects": config.follow_redirects,
        "max_redirects": config.max_redirects,
        "rate_limit_action": config.rate_limit_action,
        "throttle_after": config.throttle_after,
        "throttle_factor": config.throttle_factor,
        "verify_tls": config.verify_tls,
        "max_duration_seconds": config.max_duration,
        "pause_every": config.pause_every,
        "pause_seconds": config.pause_seconds if config.pause_every is not None else None,
        "connection_failure_threshold": config.connection_failure_threshold,
        "connection_failure_action": config.connection_failure_action,
        "connection_failure_pause_seconds": config.connection_failure_pause,
        "record_redirect_hops": config.record_redirect_hops,
        "record_timings": config.record_timings,
        "max_header_size_bytes": config.max_header_size,
        "check_cert_expiry": config.check_cert_expiry,
        "cert_warning_days": config.cert_warning_days,
        "record_headers": list(config.record_headers),
        "request_header_names": [name for name, _ in config.headers],
        "request_header_values": "[REDACTED]" if config.headers else "none",
        "user_agent": "custom (redacted)"
        if args.user_agent
        else f"HTTP-Status-Mapper/{__version__}",
        "proxy_configured": config.proxy is not None,
        "webhook_configured": bool(args.webhook),
        "webhook_timeout_seconds": args.webhook_timeout,
        "scope": {
            "allow_hosts": [redact_text(item) for item in config.allow_hosts],
            "exclude_hosts": [redact_text(item) for item in config.exclude_hosts],
            "exclude_paths": [redact_text(item) for item in config.exclude_paths],
            "authorization_notice": "Scope controls do not establish authorization.",
        },
        "normalization": {
            "normalize_hostnames": config.normalize_hostnames,
            "strip_fragments": config.strip_fragments,
        },
        "expected_statuses": list(config.expected_statuses),
        "status_rules": [
            {
                "host": redact_text(rule.host) if rule.host else None,
                "path": redact_text(rule.path) if rule.path else None,
                "statuses": list(rule.statuses),
            }
            for rule in config.status_rules
        ],
        "automation": {
            "fail_on_status": [code for group in args.fail_on_status for code in group],
            "fail_on_status_class": list(args.fail_on_status_class),
            "fail_on_unexpected": args.fail_on_unexpected,
        },
        "reports": {
            "omit_fields": list(config.omit_fields),
            "retention_days": args.retention_days,
            "prune_requested": bool(args.prune_reports),
        },
        "presentation": {
            "plain_text": args.plain_text,
            "locale": args.locale,
            "hide_url_results": args.hide_url_results,
            "compact_summary": args.compact_summary,
            "quiet": args.quiet,
            "no_color": args.no_color,
            "no_banner": args.no_banner or args.plain_text,
        },
        "log_level": args.log_level,
        "project_label": redact_text(args.project_label) if args.project_label else None,
    }


def _print_effective_settings(
    args: argparse.Namespace, config: ScanConfig, *, dry_run: bool = False
) -> None:
    label = (
        "Dry-run effective settings (no requests will be sent)"
        if dry_run
        else "Effective scan settings"
    )
    print(f"{label}:")
    settings = _effective_settings(args, config)
    for key in (
        "profile",
        "method",
        "head_fallback",
        "accept",
        "concurrency",
        "per_host_concurrency",
        "requests_per_second",
        "per_host_requests_per_second",
        "request_delay_seconds",
        "timeout_seconds",
        "retries",
        "backoff_seconds",
        "max_backoff_seconds",
        "retry_http_errors",
        "follow_redirects",
        "max_redirects",
        "verify_tls",
        "max_duration_seconds",
        "pause_every",
        "pause_seconds",
        "connection_failure_threshold",
        "connection_failure_action",
        "connection_failure_pause_seconds",
        "record_redirect_hops",
        "record_timings",
        "max_header_size_bytes",
        "check_cert_expiry",
        "cert_warning_days",
        "record_headers",
        "rate_limit_action",
        "throttle_after",
        "throttle_factor",
        "expected_statuses",
        "status_rules",
        "automation",
    ):
        value = settings[key]
        rendered = (
            json.dumps(value, ensure_ascii=False, sort_keys=True)
            if isinstance(value, (dict, list))
            else str(value)
        )
        print(f"  {key.replace('_', ' ').title()}: {rendered}")
    print(
        f"  Scope controls enabled: {bool(config.allow_hosts or config.exclude_hosts or config.exclude_paths)}"
    )
    print(f"  Custom request headers: {len(config.headers)} (values hidden)")
    print(f"  Proxy configured: {config.proxy is not None}")
    print("  Settings precedence: command line > TOML config > profile > defaults")


def _print_dry_run_config(args: argparse.Namespace, config: ScanConfig) -> None:
    _print_effective_settings(args, config, dry_run=True)


def _display_filter_active(args: argparse.Namespace) -> bool:
    return bool(
        args.status_code
        or args.status_class
        or args.only_redirects
        or args.only_errors
        or args.only_slow
        or args.sort_by
    )


def _write_outputs(
    args: argparse.Namespace,
    results: Sequence[ScanResult],
    summary: dict[str, object],
    metadata: dict[str, object],
    terminal: Terminal,
    comparison: dict[str, object] | None = None,
    *,
    csv_streamed: bool = False,
) -> bool:
    failed = False
    selected_fields = tuple(args.columns or FIELDNAMES)
    compact_json = args.json_format == "compact"
    outputs: list[tuple[str, str | None, Any]] = [
        (
            "CSV",
            args.csv_output,
            lambda path: write_csv(path, results, fields=selected_fields),
        ),
        (
            "JSON",
            args.json_output,
            lambda path: write_json(path, results, fields=selected_fields, compact=compact_json),
        ),
        (
            "Report JSON",
            args.report_json,
            lambda path: write_full_report_json(
                path,
                results,
                summary,
                metadata,
                fields=selected_fields,
                compact=compact_json,
            ),
        ),
        (
            "Markdown",
            args.markdown_output,
            lambda path: write_markdown_summary(path, summary, metadata),
        ),
        (
            "HTML",
            args.html_report,
            lambda path: write_html_report(
                path,
                results,
                summary,
                theme=args.html_theme,
                metadata=metadata,
                page_size=args.html_page_size,
            ),
        ),
    ]
    if comparison is not None:
        outputs.extend(
            [
                (
                    "Comparison JSON",
                    args.comparison_json,
                    lambda path: write_comparison_json(path, comparison),
                ),
                (
                    "Comparison CSV",
                    args.comparison_csv,
                    lambda path: write_comparison_csv(path, comparison),
                ),
            ]
        )
    for label, path, writer in outputs:
        if not path or (label == "CSV" and csv_streamed):
            continue
        try:
            writer(path)
            safe_path = redact_text(str(path))
            print(f"{label} saved: {safe_path}")
            write_sha256(path)
            print(f"SHA-256 saved: {safe_path}.sha256")
        except (OSError, ValueError) as exc:
            if isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT}:
                message = f"insufficient disk space or quota while writing {label}; existing scan results were preserved"
            else:
                message = f"could not write {label} output: {redact_text(str(exc))}"
            terminal.print_error(message)
            failed = True
    return failed


def _run_metadata(
    args: argparse.Namespace,
    config: ScanConfig,
    report: ScanReport,
    run_id: str,
) -> dict[str, object]:
    started = report.started_at or datetime.now(timezone.utc)
    finished = report.finished_at or datetime.now(timezone.utc)
    complete = (
        not report.interrupted
        and not report.duration_exceeded
        and report.completed_count >= report.valid_count
    )
    return {
        "run_id": run_id,
        "tool_version": __version__,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "started_at": started.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "finished_at": finished.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "duration_seconds": report.elapsed_seconds,
        "completed_count": report.completed_count,
        "valid_count": report.valid_count,
        "complete": complete,
        "interrupted": report.interrupted,
        "duration_exceeded": report.duration_exceeded,
        "result_fields": list(args.columns or FIELDNAMES),
        "project_label": redact_text(args.project_label) if args.project_label else None,
        "effective_settings": _effective_settings(args, config),
    }


def _invalid_result(entry: InputEntry, config: ScanConfig) -> ScanResult:
    secrets = _request_secret_values(config)
    return ScanResult(
        input_line=entry.line_number,
        original_url=redact_values(entry.original_url, secrets),
        status_code=None,
        response_time_ms=None,
        final_url=None,
        redirect_count=0,
        error_type="invalid_url",
        error=redact_values(entry.validation_error or "URL has no valid hostname", secrets),
        response_headers={},
        normalized_url=(
            redact_values(entry.normalized_url, secrets)
            if entry.normalized_url and "normalized-url" not in config.omit_fields
            else None
        ),
        request_method=config.method,
        warnings=(list(entry.quality_warnings) if "warnings" not in config.omit_fields else []),
    )


def _prune_old_reports(directory: str | Path, retention_days: int, *, confirmed: bool) -> int:
    if not confirmed:
        raise ValueError("deleting old reports requires the explicit --confirm-prune flag")
    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"report retention directory does not exist: {root}")
    cutoff = datetime.now().timestamp() - retention_days * 86400
    deleted = 0
    report_suffixes = {".csv", ".json", ".jsonl", ".html"}
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file() or path.suffix.casefold() not in report_suffixes:
            continue
        if path.name.endswith(".checkpoint.json") or path.stat().st_mtime >= cutoff:
            continue
        path.unlink()
        sidecar = path.with_name(path.name + ".sha256")
        if sidecar.is_file() and not sidecar.is_symlink():
            sidecar.unlink()
        deleted += 1
    return deleted


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    raw_args = list(argv if argv is not None else sys.argv[1:])
    args = parser.parse_args(raw_args)
    try:
        _apply_cli_config(args, parser, raw_args)
    except ConfigFileError as exc:
        parser.error(str(exc))

    try:
        validate_exporter_options(args.exporter, args.exporter_output)
    except ValueError as exc:
        parser.error(str(exc))
    if args.columns and len(args.columns) != len(set(args.columns)):
        parser.error("--column values must be unique; select each result field once")
    if args.trend_json and not args.history_json:
        parser.error("--trend-json requires at least one --history-json report")
    if args.resume and not args.checkpoint:
        parser.error("--resume requires --checkpoint PATH")
    if (args.comparison_json or args.comparison_csv) and not args.compare:
        parser.error("--comparison-json/--comparison-csv require --compare JSON")
    if args.prune_reports and args.retention_days is None:
        args.retention_days = 30
    if args.prune_reports and ("confirm_prune" not in args._cli_explicit or not args.confirm_prune):
        parser.error("--prune-reports requires the explicit --confirm-prune flag")

    if args.show_config:
        try:
            config = _build_config(args)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(_effective_settings(args, config), ensure_ascii=False, indent=2))
        return 0

    if args.prune_reports and not (args.input or args.url or args.stdin or args.interactive):
        try:
            deleted = _prune_old_reports(
                args.prune_reports,
                args.retention_days,
                confirmed=args.confirm_prune,
            )
        except (OSError, ValueError) as exc:
            print(f"Error: {redact_text(str(exc))}", file=sys.stderr)
            return 2
        print(f"Retention prune complete: removed {deleted} old report file(s).")
        return 0

    if not (args.input or args.url or args.stdin) and not args.interactive:
        parser.error("provide --input, --url, or --stdin (or use --interactive)")

    if args.interactive:
        try:
            _interactive_setup(args)
        except (EOFError, KeyboardInterrupt):
            print("Interactive setup cancelled.", file=sys.stderr)
            return 130

    terminal = Terminal(no_color=args.no_color, plain_text=args.plain_text, locale=args.locale)
    logger = configure_logging(args.log_level)

    input_path = Path(args.input).expanduser() if args.input else None
    output_values = (
        args.csv_output,
        args.json_output,
        args.jsonl_output,
        args.report_json,
        args.html_report,
        args.markdown_output,
        args.trend_json,
        args.exporter_output,
        args.checkpoint,
        args.comparison_json,
        args.comparison_csv,
    )
    output_paths = tuple(Path(value).expanduser() if value else None for value in output_values)
    checkpoint_path = Path(args.checkpoint).expanduser() if args.checkpoint else None
    compare_path = Path(args.compare).expanduser() if args.compare else None

    history_paths = [Path(value).expanduser() for value in args.history_json]
    source_paths = ([compare_path] if compare_path is not None else []) + history_paths
    collisions = {
        candidate
        for path in output_paths
        if path is not None
        for candidate in (
            path.resolve(),
            path.resolve().with_name(path.resolve().name + ".sha256"),
        )
    }
    if any(source.resolve() in collisions for source in source_paths):
        terminal.print_error(
            "comparison/history input must not be overwritten by an output or checksum"
        )
        return 2

    try:
        _validate_paths(input_path, output_paths, source_paths)
        config = _build_config(args)
        batch = _load_batch(args)
        history_reports = load_history_reports(history_paths) if history_paths else []
        if compare_path is not None:
            load_history_reports([compare_path])  # validate before any network request is sent
    except (ValueError, InputFileError, OSError) as exc:
        terminal.print_error(f"preflight failed: {redact_text(str(exc))}")
        return 2

    report_output_paths = tuple(path for path in output_paths if path is not None)
    overwrite_conflicts = _existing_output_conflicts(
        report_output_paths, checkpoint_path=checkpoint_path
    )
    if overwrite_conflicts and not args.overwrite:
        terminal.print_error(
            f"output already exists ({redact_text(str(overwrite_conflicts[0]))}); "
            "use --overwrite to replace existing reports"
        )
        return 2

    entries = batch.entries
    truncated_count = 0
    if args.max_urls is not None and len(entries) > args.max_urls:
        truncated_count = len(entries) - args.max_urls
        entries = entries[: args.max_urls]

    terminal.print_banner(no_banner=args.no_banner or args.plain_text)
    if config.allow_hosts or config.exclude_hosts or config.exclude_paths:
        terminal.print_warning(
            "Scope controls are request guardrails only; they do not establish authorization."
        )
    if args.no_verify_tls:
        terminal.print_warning(
            "TLS certificate verification is disabled; HTTPS connections are not verified."
        )
    distinct_hosts = {entry.host for entry in entries if entry.is_valid and entry.host}
    if len(distinct_hosts) >= LARGE_HOST_WARNING_THRESHOLD:
        terminal.print_warning(
            f"Input contains {len(distinct_hosts)} distinct hosts; verify authorization and use conservative rates."
        )
    _print_input_preview(batch, entries, truncated_count, config)

    if args.dry_run:
        _print_dry_run_config(args, config)
        print("Dry run complete; no network requests were sent.")
        return (
            1
            if any(
                not entry.is_valid or scope_violation(entry.request_url, config) is not None
                for entry in entries
            )
            else 0
        )
    if args.check_input:
        print("Input check complete; no network requests were sent.")
        return (
            1
            if any(
                not entry.is_valid or scope_violation(entry.request_url, config) is not None
                for entry in entries
            )
            else 0
        )

    if checkpoint_path is not None and checkpoint_path.exists() and not args.resume:
        terminal.print_error(
            "checkpoint already exists; use --resume or choose a new checkpoint path"
        )
        return 2

    try:
        resume_results = (
            load_checkpoint(
                checkpoint_path,
                batch=batch,
                config=config,
                entries=entries,
                deduplicate=args.deduplicate,
                max_urls=args.max_urls,
                input_format=args.input_format,
                url_column=args.url_column,
            )
            if args.resume and checkpoint_path is not None
            else {}
        )
    except CheckpointError as exc:
        terminal.print_error(str(exc))
        return 2

    try:
        exporter = load_exporter(args.exporter) if args.exporter else None
    except Exception as exc:
        terminal.print_error(
            f"could not load explicitly selected exporter {redact_text(str(args.exporter))!r}: "
            f"{redact_text(str(exc))}"
        )
        return 2

    if not args.quiet:
        _print_effective_settings(args, config)
        print(
            f"Scanning {sum(entry.is_valid for entry in entries)} valid URL(s) with "
            f"concurrency {config.concurrency} (per-host: {config.per_host_concurrency})."
        )
        if _display_filter_active(args):
            print(
                "Display filters/sorting affect terminal rows only; result exports keep all completed results."
            )

    run_id = uuid.uuid4().hex
    csv_writer: CsvStreamWriter | None = None
    csv_state: dict[str, OSError | None] = {"error": None}
    jsonl_writer: JsonlStreamWriter | None = None
    jsonl_state: dict[str, str | None] = {"error": None}
    stream_destination = "CSV"
    try:
        selected_fields = tuple(args.columns or FIELDNAMES)
        if args.csv_output:
            csv_writer = CsvStreamWriter(args.csv_output, fields=selected_fields)
        stream_destination = "JSONL"
        if args.jsonl_output:
            jsonl_writer = JsonlStreamWriter(args.jsonl_output, fields=selected_fields)
        for entry in entries:
            initial_result = (
                _invalid_result(entry, config)
                if not entry.is_valid
                else resume_results.get(entry.index)
            )
            if initial_result is not None:
                if csv_writer is not None:
                    stream_destination = "CSV"
                    csv_writer.append(initial_result)
                if jsonl_writer is not None:
                    stream_destination = "JSONL"
                    jsonl_writer.append(initial_result)
    except OSError as exc:
        if csv_writer is not None:
            csv_writer.abort()
        if jsonl_writer is not None:
            jsonl_writer.abort()
        if exc.errno in {errno.ENOSPC, errno.EDQUOT}:
            terminal.print_error(
                f"insufficient disk space or quota while initializing {stream_destination} output"
            )
        else:
            terminal.print_error(
                f"could not initialize {stream_destination} output: {redact_text(str(exc))}"
            )
        return 2

    line_to_index = {entry.line_number: entry.index for entry in entries}
    checkpoint_results = dict(resume_results)
    checkpoint_state: dict[str, object] = {"since_save": 0, "error": None}

    def on_result(result: ScanResult, completed: int, total: int, elapsed: float) -> None:
        if csv_writer is not None and csv_state["error"] is None:
            try:
                csv_writer.append(result)
            except OSError as exc:
                csv_state["error"] = exc
                csv_writer.abort()
        if jsonl_writer is not None and jsonl_state["error"] is None:
            try:
                jsonl_writer.append(result)
            except OSError as exc:
                jsonl_state["error"] = str(exc)
                jsonl_writer.abort()
        if checkpoint_path is None:
            return
        index = line_to_index.get(result.input_line)
        if index is not None:
            checkpoint_results[index] = result
        checkpoint_state["since_save"] = int(checkpoint_state["since_save"]) + 1
        if int(checkpoint_state["since_save"]) < args.checkpoint_every:
            return
        try:
            save_checkpoint(
                checkpoint_path,
                batch=batch,
                config=config,
                entries=entries,
                results_by_index=checkpoint_results,
                deduplicate=args.deduplicate,
                max_urls=args.max_urls,
                input_format=args.input_format,
                url_column=args.url_column,
            )
            checkpoint_state["since_save"] = 0
            logger.info(
                "checkpoint_saved",
                extra={"event": "checkpoint_saved", "completed": len(checkpoint_results)},
            )
        except (OSError, ValueError) as exc:
            checkpoint_state["error"] = redact_text(str(exc))
            if isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT}:
                terminal.print_error(
                    "insufficient disk space or quota while saving checkpoint; scan will continue"
                )
            else:
                terminal.print_error("periodic checkpoint save failed; scan will continue")

    callback = (
        on_result
        if (not args.quiet or checkpoint_path is not None or jsonl_writer or csv_writer)
        else None
    )

    def progress_callback(snapshot: ProgressSnapshot) -> None:
        if terminal.interactive:
            terminal.print_dashboard(snapshot)
        else:
            terminal.print_progress_snapshot(snapshot)

    dashboard_callback = progress_callback if not args.quiet else None
    try:
        report = _run_async(
            scan_entries(
                entries,
                config,
                duplicates_found=batch.duplicates_found,
                duplicates_skipped=batch.duplicates_skipped,
                truncated_count=truncated_count,
                resume_results=resume_results,
                on_result=callback,
                on_progress=dashboard_callback,
            )
        )
    except KeyboardInterrupt:
        if csv_writer is not None:
            csv_writer.abort()
        if jsonl_writer is not None:
            jsonl_writer.abort()
        terminal.print_warning(
            "Interrupted before results could be finalized; periodic checkpoint data may be available."
        )
        return 130
    if terminal.interactive and not args.quiet:
        terminal.end_dashboard()

    results = [result for result in report.results if result is not None]
    if checkpoint_path is not None:
        for index, result in enumerate(report.results):
            if result is not None and entries[index].is_valid:
                checkpoint_results[index] = result
        try:
            save_checkpoint(
                checkpoint_path,
                batch=batch,
                config=config,
                entries=entries,
                results_by_index=checkpoint_results,
                deduplicate=args.deduplicate,
                max_urls=args.max_urls,
                input_format=args.input_format,
                url_column=args.url_column,
            )
            logger.info(
                "checkpoint_saved",
                extra={"event": "checkpoint_saved", "completed": len(checkpoint_results)},
            )
        except (OSError, ValueError) as exc:
            checkpoint_state["error"] = redact_text(str(exc))
            if isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT}:
                terminal.print_error(
                    "insufficient disk space or quota while saving final checkpoint; completed scan results remain available"
                )
            else:
                terminal.print_error(
                    "final checkpoint save failed; completed scan results remain available"
                )

    summary = build_summary(results, report)
    metadata = _run_metadata(args, config, report, run_id)
    summary["run_id"] = run_id
    summary["started_at"] = metadata["started_at"]
    summary["finished_at"] = metadata["finished_at"]
    summary["tool_version"] = __version__

    comparison: dict[str, object] | None = None
    if compare_path is not None:
        try:
            comparison = compare_with_json(compare_path, results)
            summary["comparison"] = comparison["summary"]
        except (OSError, ValueError) as exc:
            terminal.print_error(str(exc))
            comparison = None
            comparison_error = True
        else:
            comparison_error = False
    else:
        comparison_error = False

    history_trends: dict[str, object] | None = None
    if history_reports:
        history_trends = build_trends(history_reports, results, metadata)
        summary["history_trends"] = history_trends["summary"]

    displayed = filter_results(
        results,
        status_codes={code for group in args.status_code for code in group} or None,
        status_classes=set(args.status_class) or None,
        only_redirects=args.only_redirects,
        only_errors=args.only_errors,
        only_slow=args.only_slow,
        slow_threshold_ms=args.slow_threshold_ms,
        sort_by=args.sort_by,
    )
    if not args.quiet and not args.hide_url_results:
        if displayed:
            for position, result in enumerate(displayed, start=1):
                terminal.print_result(result, position, len(displayed))
        else:
            print("No completed results match the display filters.")
    elif args.hide_url_results and not args.quiet:
        print(
            "Individual URL rows are hidden; full completed results remain in configured exports."
        )

    if comparison is not None:
        comp_summary = comparison["summary"]
        assert isinstance(comp_summary, dict)
        print(
            "Comparison: "
            f"added={comp_summary['added']}, removed={comp_summary['removed']}, "
            f"status_changed={comp_summary['status_changed']}, "
            f"new_errors={comp_summary['new_errors']}, recovered={comp_summary['recovered']}"
        )
        if comp_summary["added"]:
            print(f"  Newly added URLs: {comp_summary['added']}")
        if comp_summary["removed"]:
            print(f"  Removed URLs: {comp_summary['removed']}")

    if history_trends is not None:
        trend_summary = history_trends["summary"]
        assert isinstance(trend_summary, dict)
        print(
            "Historical trends: "
            f"runs={trend_summary['reports_compared']}, urls={trend_summary['urls_tracked']}, "
            f"status changes={trend_summary['urls_with_status_changes']}, "
            f"repeated failures={trend_summary['urls_with_repeated_failures']}, "
            f"frequent status changes={trend_summary['urls_with_frequent_status_changes']}"
        )

    if csv_writer is not None and csv_state["error"] is None:
        try:
            csv_writer.finish()
            safe_csv_path = redact_text(str(args.csv_output))
            print(f"CSV saved: {safe_csv_path}")
            write_sha256(args.csv_output)
            print(f"SHA-256 saved: {safe_csv_path}.sha256")
        except (OSError, ValueError) as exc:
            csv_state["error"] = exc if isinstance(exc, OSError) else OSError(str(exc))
            csv_writer.abort()
    output_failed = _write_outputs(
        args,
        results,
        summary,
        metadata,
        terminal,
        comparison,
        csv_streamed=csv_writer is not None,
    )
    if csv_state["error"] is not None:
        error = csv_state["error"]
        assert error is not None
        if error.errno in {errno.ENOSPC, errno.EDQUOT}:
            terminal.print_error(
                "insufficient disk space or quota while streaming CSV; scan results were retained in memory/checkpoint"
            )
        else:
            terminal.print_error(
                "CSV output failed; scan results were retained in memory/checkpoint"
            )
        output_failed = True
    if jsonl_writer is not None and jsonl_state["error"] is None:
        try:
            jsonl_writer.finish(summary, metadata)
            safe_jsonl_path = redact_text(str(args.jsonl_output))
            print(f"JSON Lines saved: {safe_jsonl_path}")
            write_sha256(args.jsonl_output)
            print(f"SHA-256 saved: {safe_jsonl_path}.sha256")
        except (OSError, ValueError) as exc:
            jsonl_writer.abort()
            jsonl_state["error"] = str(exc)
    if jsonl_state["error"] is not None:
        message = str(jsonl_state["error"])
        if "No space left on device" in message or "Disk quota exceeded" in message:
            terminal.print_error(
                "insufficient disk space or quota while streaming JSONL; scan results were retained in memory/checkpoint"
            )
        else:
            terminal.print_error(
                "JSONL output failed; scan results were retained in memory/checkpoint"
            )
        output_failed = True

    if args.trend_json and history_trends is not None:
        try:
            write_trends_json(args.trend_json, history_trends)
            safe_path = redact_text(str(args.trend_json))
            print(f"Trend JSON saved: {safe_path}")
            write_sha256(args.trend_json)
            print(f"SHA-256 saved: {safe_path}.sha256")
        except (OSError, ValueError) as exc:
            terminal.print_error(f"could not write trend JSON: {redact_text(str(exc))}")
            output_failed = True

    if exporter is not None:
        try:
            exporter(
                Path(args.exporter_output).expanduser(),
                results,
                summary,
                metadata,
            )
            safe_path = redact_text(str(args.exporter_output))
            print(f"Exporter output saved: {safe_path}")
            write_sha256(args.exporter_output)
            print(f"SHA-256 saved: {safe_path}.sha256")
        except Exception as exc:
            terminal.print_error(
                f"exporter {redact_text(str(args.exporter))!r} failed; other outputs were preserved: "
                f"{redact_text(str(exc))}"
            )
            output_failed = True

    webhook_failed = False
    if args.webhook:
        delivered, error = asyncio.run(
            send_webhook(
                args.webhook,
                summary,
                metadata,
                timeout_seconds=args.webhook_timeout,
            )
        )
        if delivered:
            print("Webhook summary delivered.")
        else:
            terminal.print_warning(f"{error}; scan outputs and checkpoints were kept")
            webhook_failed = True

    if args.prune_reports:
        try:
            deleted = _prune_old_reports(
                args.prune_reports,
                args.retention_days,
                confirmed=args.confirm_prune,
            )
            print(f"Retention prune complete: removed {deleted} old report file(s).")
        except (OSError, ValueError) as exc:
            terminal.print_error(f"report retention prune failed: {exc}")
            output_failed = True

    _print_summary(
        report,
        results,
        summary,
        metadata=metadata,
        compact=args.compact_summary,
        locale=args.locale,
    )

    fail_statuses = {code for group in args.fail_on_status for code in group}
    fail_classes = set(args.fail_on_status_class)
    policy_failure = any(
        result.status_code in fail_statuses
        or (result.status_code is not None and f"{result.status_code // 100}xx" in fail_classes)
        for result in results
    )
    policy_failure = policy_failure or (
        args.fail_on_unexpected and any(result.expected is False for result in results)
    )
    if comparison_error or output_failed or checkpoint_state["error"] is not None or webhook_failed:
        return 2
    if report.interrupted:
        return 130
    if report.duration_exceeded:
        return 124
    if policy_failure or any(result.error_type is not None for result in results):
        return 1
    return 0


def _print_summary(
    report: ScanReport,
    results: Sequence[ScanResult],
    summary: dict[str, object],
    *,
    metadata: dict[str, object] | None = None,
    compact: bool = False,
    locale: str = "en",
) -> None:
    metadata = metadata or {}
    if compact:
        is_complete = (
            metadata.get("complete", True) is not False
            and not report.interrupted
            and not report.duration_exceeded
            and report.completed_count >= report.valid_count
        )
        print(
            translate(
                "compact_summary",
                locale,
                run_id=metadata.get("run_id", "n/a"),
                state=translate("complete" if is_complete else "incomplete", locale),
                responses=summary["http_responses"],
                errors=summary["other_errors"],
                invalid=summary["invalid_urls"],
                unexpected=summary["unexpected_count"],
                p95=_format_ms(summary.get("p95_ms")),
                duration=report.elapsed_seconds,
            )
        )
        return

    status_counts = summary["status_counts"]
    class_counts = summary["class_counts"]
    error_counts = summary["error_counts"]
    print(f"\n{translate('summary', locale)}")
    print(f"  {translate('run_id', locale)}: {metadata.get('run_id', 'n/a')}")
    print(f"  {translate('tool_version', locale)}: {metadata.get('tool_version', __version__)}")
    print(f"  {translate('started_utc', locale)}: {metadata.get('started_at', 'n/a')}")
    print(f"  {translate('finished_utc', locale)}: {metadata.get('finished_at', 'n/a')}")
    if metadata.get("project_label"):
        print(f"  Project/change label: {metadata['project_label']}")
    print(
        f"  {translate('requests_completed', locale)}: "
        f"{report.completed_count}/{report.valid_count}"
    )
    if report.interrupted:
        print(
            "  "
            + translate(
                "interrupted",
                locale,
                remaining=report.valid_count - report.completed_count,
            )
        )
    if report.duration_exceeded:
        print("  " + translate("duration_reached", locale))
    print(f"  {translate('http_responses', locale)}: {summary['http_responses']}")
    print(f"  By status code: {status_counts or 'none'}")
    print(f"  By status class: {class_counts}")
    print(f"  {translate('invalid_urls', locale)}: {summary['invalid_urls']}")
    print(f"  {translate('timeouts', locale)}: {summary['timeouts']}")
    print(f"  {translate('other_errors', locale)}: {summary['other_errors']}")
    print(f"  Error categories: {error_counts or 'none'}")
    print(
        f"  Expected/unexpected: {summary['expected_count']}/{summary['unexpected_count']} "
        "(unassessed results excluded)"
    )
    print(f"  Result warnings: {summary['warning_count']}")
    print(f"  Duplicates found/skipped: {report.duplicates_found}/{report.duplicates_skipped}")
    print(f"  Entries truncated by --max-urls: {report.truncated_count}")
    print(f"  {translate('elapsed', locale)}: {report.elapsed_seconds:.2f}s")

    for label, key in (
        ("Minimum", "minimum_ms"),
        ("Maximum", "maximum_ms"),
        ("Average", "average_ms"),
        ("Median", "median_ms"),
        ("P90", "p90_ms"),
        ("P95", "p95_ms"),
    ):
        print(f"  {label} response time: {_format_ms(summary.get(key))}")

    host_groups = summary.get("host_groups", {})
    if isinstance(host_groups, dict) and host_groups:
        print("  By hostname (status counts; errors):")
        for host, values in list(host_groups.items())[:15]:
            print(
                f"    {host}: {values.get('status_counts', {}) or 'no HTTP responses'}; "
                f"errors={values.get('error_counts', {}) or 'none'}"
            )
        if len(host_groups) > 15:
            print(f"    ... {len(host_groups) - 15} additional hostname group(s)")

    if summary.get("comparison"):
        print(f"  Comparison: {summary['comparison']}")
    slowest = summary["slowest"]
    if slowest:
        print("  Slowest URLs:")
        for item in slowest:
            print(f"    {item['response_time_ms']:.2f} ms  {item['original_url']}")


def _format_ms(value: object) -> str:
    return f"{value:.2f} ms" if isinstance(value, (int, float)) else "n/a"
