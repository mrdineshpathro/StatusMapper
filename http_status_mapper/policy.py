"""Hostname scope checks and configurable expected-status policy evaluation."""

from __future__ import annotations

import fnmatch
import re
from urllib.parse import urlsplit

from .input import normalize_hostname
from .models import ScanConfig, StatusRule

_STATUS_RANGE = re.compile(r"^(\d{3})(?:-(\d{3}))?$")


def parse_status_expressions(values: tuple[str, ...] | list[str]) -> tuple[tuple[int, int], ...]:
    """Parse values such as ``200``, ``200-299``, or comma-separated ranges."""
    ranges: list[tuple[int, int]] = []
    for expression in values:
        for part in expression.split(","):
            match = _STATUS_RANGE.fullmatch(part.strip())
            if match is None:
                raise ValueError(f"invalid HTTP status expression {part!r}; use 200 or 200-299")
            start = int(match.group(1))
            end = int(match.group(2) or start)
            if not 100 <= start <= end <= 599:
                raise ValueError(f"HTTP status expression {part!r} must be within 100-599")
            ranges.append((start, end))
    if not ranges:
        raise ValueError("at least one expected HTTP status is required")
    return tuple(ranges)


def status_is_expected(status: int, expressions: tuple[str, ...] | list[str]) -> bool:
    return any(start <= status <= end for start, end in parse_status_expressions(expressions))


def _host_matches(pattern: str, hostname: str) -> bool:
    wildcard = pattern.startswith("*.")
    base = normalize_hostname(pattern[2:] if wildcard else pattern)
    if base is None:
        return False
    return hostname.endswith(f".{base}") and hostname != base if wildcard else hostname == base


def scope_violation(value: str, config: ScanConfig) -> str | None:
    """Return a reason when a URL falls outside the configured host/path scope."""
    try:
        parsed = urlsplit(value)
        hostname = normalize_hostname(parsed.hostname or "")
    except ValueError:
        return "URL cannot be checked against scope controls"
    if hostname is None:
        return "URL hostname is invalid for scope controls"
    if config.allow_hosts and not any(_host_matches(item, hostname) for item in config.allow_hosts):
        return "hostname is outside the configured allowlist"
    if any(_host_matches(item, hostname) for item in config.exclude_hosts):
        return "hostname is excluded by scope controls"
    if any(fnmatch.fnmatchcase(parsed.path or "/", pattern) for pattern in config.exclude_paths):
        return "URL path is excluded by scope controls"
    return None


def _rule_host_match(pattern: str | None, hostname: str) -> bool:
    return pattern is None or _host_matches(pattern, hostname)


def _rule_path_match(pattern: str | None, path: str) -> bool:
    return pattern is None or fnmatch.fnmatchcase(path or "/", pattern)


def expected_status_for_url(
    url: str,
    status: int | None,
    default_statuses: tuple[str, ...],
    rules: tuple[StatusRule, ...],
) -> bool | None:
    """Resolve matching policy; host+path outranks host, path, and global default."""
    if status is None:
        return None
    try:
        parsed = urlsplit(url)
        hostname = normalize_hostname(parsed.hostname or "")
    except ValueError:
        return None
    if hostname is None:
        return None
    path = parsed.path or "/"
    matches: list[tuple[int, int, int, tuple[str, ...]]] = []
    for index, rule in enumerate(rules):
        if not _rule_host_match(rule.host, hostname) or not _rule_path_match(rule.path, path):
            continue
        specificity = sum(char not in "*?[]" for char in (rule.host or "") + (rule.path or ""))
        priority = 3 if rule.host and rule.path else 2 if rule.host else 1
        matches.append((priority, specificity, index, rule.statuses))
    expressions = max(matches)[3] if matches else default_statuses
    if not expressions:
        return None
    return status_is_expected(status, expressions)
