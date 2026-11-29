"""Read and validate text, CSV, stdin, and single-URL input sources."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
from pathlib import Path
from typing import Iterable, TextIO
from urllib.parse import urlsplit, urlunsplit

import idna

from .models import InputBatch, InputEntry
from .redaction import redact_url

MAX_DUPLICATE_PREVIEW = 5


class InputFileError(Exception):
    """Raised when input cannot be read or its selected CSV column is absent."""


def normalize_hostname(hostname: str) -> str | None:
    """Normalize DNS names, trailing dots, and IP literals for host-level controls."""
    normalized = hostname.rstrip(".")
    if not normalized:
        return None
    if ":" in normalized:
        try:
            return ipaddress.IPv6Address(normalized).compressed.casefold()
        except ValueError:
            return None
    try:
        # Do not casefold Unicode before IDNA2008: ``ß`` casefolds to ``ss``.
        # Python's IDNA2003 codec also applies transitional mappings and can
        # discard joiners, so use strict IDNA2008 validation instead.
        return idna.encode(normalized, uts46=False, std3_rules=True).decode("ascii").casefold()
    except idna.IDNAError:
        return None


def normalize_url(
    value: str,
    *,
    normalize_hostnames: bool = False,
    strip_fragments: bool = False,
) -> str:
    """Normalize only requested URL identity parts; preserve path and query verbatim."""
    if not normalize_hostnames and not strip_fragments:
        return value
    try:
        parsed = urlsplit(value)
        netloc = parsed.netloc
        if normalize_hostnames and parsed.hostname:
            host = normalize_hostname(parsed.hostname)
            if host is not None:
                userinfo = f"{netloc.rsplit('@', 1)[0]}@" if "@" in netloc else ""
                rendered_host = f"[{host}]" if ":" in host else host
                port = parsed.port
                port_text = f":{port}" if port is not None else ""
                netloc = f"{userinfo}{rendered_host}{port_text}"
        return urlunsplit(
            (
                parsed.scheme.casefold() if normalize_hostnames else parsed.scheme,
                netloc,
                parsed.path,
                parsed.query,
                "" if strip_fragments else parsed.fragment,
            )
        )
    except ValueError:
        return value


def validate_url(value: str) -> tuple[str | None, str | None]:
    """Return ``(host, None)`` for valid HTTP(S) URLs or ``(None, reason)``.

    Embedded URL credentials are rejected: this utility does not provide
    authentication or access-control bypass functionality.
    """
    if any(character.isspace() or ord(character) < 0x20 for character in value):
        return None, "URL contains whitespace; percent-encode spaces and tabs"

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return None, "URL scheme must be http or https"
        if not parsed.netloc or not parsed.hostname:
            return None, "URL must include a hostname"
        if parsed.username is not None or parsed.password is not None:
            return None, "credentials embedded in URLs are not supported"
        _ = parsed.port
        normalized_host = normalize_hostname(parsed.hostname)
        if normalized_host is None:
            return None, "URL hostname is invalid"
    except ValueError as exc:
        return None, f"malformed URL: {exc}"

    return normalized_host, None


def _candidate_lines(
    handle: TextIO,
    *,
    input_format: str,
    url_column: str,
) -> Iterable[tuple[int, str]]:
    if input_format == "text":
        for line_number, raw_line in enumerate(handle, start=1):
            url = raw_line.rstrip("\r\n")
            if not url.strip() or url.lstrip().startswith("#"):
                continue
            yield line_number, url
        return

    reader = csv.DictReader(handle, strict=True)
    if not reader.fieldnames:
        raise InputFileError("CSV input is empty or has no header row")
    if url_column not in reader.fieldnames:
        raise InputFileError(f"CSV input has no URL column named {url_column!r}")
    for row in reader:
        value = row.get(url_column)
        url = value if isinstance(value, str) else ""
        if url.strip():
            yield reader.line_num, url


def _quality_warnings(value: str, validation_error: str | None) -> tuple[str, ...]:
    warnings: list[str] = []
    if value != value.strip():
        warnings.append("leading or trailing whitespace; this entry was not changed")
    if validation_error == "URL scheme must be http or https":
        warnings.append("use an absolute http:// or https:// URL")
    elif validation_error == "URL must include a hostname":
        warnings.append("include a hostname after the http:// or https:// scheme")

    try:
        parsed = urlsplit(value.strip())
        if parsed.username is not None or parsed.password is not None:
            warnings.append("embedded URL credentials are unsupported and will not be used")
        if parsed.fragment:
            warnings.append("URL fragments are not sent in HTTP requests")
        port = parsed.port
        if port is not None:
            default_port = 443 if parsed.scheme.casefold() == "https" else 80
            if port != default_port:
                warnings.append(f"non-default port {port}; verify that this target is intended")
    except ValueError:
        pass
    return tuple(dict.fromkeys(warnings))


def _redact_input_url(value: str) -> str:
    """Redact a candidate while retaining surrounding whitespace for invalid-input review."""
    left = len(value) - len(value.lstrip())
    right = len(value.rstrip())
    if right < left:
        return value
    return value[:left] + redact_url(value[left:right]) + value[right:]


def batch_from_lines(
    candidates: Iterable[tuple[int, str]],
    *,
    deduplicate: bool = False,
    normalize_hostnames: bool = False,
    strip_fragments: bool = False,
) -> InputBatch:
    """Validate candidate URLs, preserving order and counting duplicates."""
    entries: list[InputEntry] = []
    seen: set[str] = set()
    duplicates_found = 0
    duplicates_skipped = 0
    source_records = 0
    duplicate_entries: list[tuple[int, str]] = []
    duplicate_hasher = hashlib.sha256()

    for line_number, raw_url in candidates:
        request_url = raw_url
        if not request_url.strip():
            continue
        source_records += 1
        host, error = validate_url(request_url)
        quality_warnings = _quality_warnings(request_url, error)
        normalized_url = request_url
        if error is None:
            normalized_url = normalize_url(
                request_url,
                normalize_hostnames=normalize_hostnames,
                strip_fragments=strip_fragments,
            )
            host, error = validate_url(normalized_url)
        scan_url = normalized_url if error is None else request_url
        duplicate_key = (
            normalized_url
            if error is None and (normalize_hostnames or strip_fragments)
            else request_url
        )
        duplicate = duplicate_key in seen
        if duplicate:
            duplicates_found += 1
            duplicate_bytes = f"{line_number}\0{request_url}".encode(
                "utf-8", errors="surrogatepass"
            )
            duplicate_hasher.update(len(duplicate_bytes).to_bytes(8, "big"))
            duplicate_hasher.update(duplicate_bytes)
            if len(duplicate_entries) < MAX_DUPLICATE_PREVIEW:
                duplicate_entries.append((line_number, request_url))
            if deduplicate:
                duplicates_skipped += 1
                continue
        seen.add(duplicate_key)

        entries.append(
            InputEntry(
                index=len(entries),
                line_number=line_number,
                original_url=_redact_input_url(request_url),
                request_url=scan_url,
                host=host,
                validation_error=error,
                normalized_url=(
                    redact_url(normalized_url)
                    if error is None and (normalize_hostnames or strip_fragments)
                    else None
                ),
                quality_warnings=quality_warnings,
            )
        )

    return InputBatch(
        entries=entries,
        duplicates_found=duplicates_found,
        duplicates_skipped=duplicates_skipped,
        source_records=source_records,
        duplicate_entries=duplicate_entries,
        duplicate_fingerprint=duplicate_hasher.hexdigest(),
    )


def load_stream(
    handle: TextIO,
    *,
    input_format: str = "text",
    url_column: str = "url",
    deduplicate: bool = False,
    normalize_hostnames: bool = False,
    strip_fragments: bool = False,
) -> InputBatch:
    """Parse a text or CSV stream without closing it."""
    if input_format not in {"text", "csv"}:
        raise InputFileError("input format must be text or csv")
    try:
        return batch_from_lines(
            _candidate_lines(handle, input_format=input_format, url_column=url_column),
            deduplicate=deduplicate,
            normalize_hostnames=normalize_hostnames,
            strip_fragments=strip_fragments,
        )
    except csv.Error as exc:
        raise InputFileError(f"cannot parse CSV input: {exc}") from exc


def load_input(
    path: str | Path,
    *,
    input_format: str = "text",
    url_column: str = "url",
    deduplicate: bool = False,
    normalize_hostnames: bool = False,
    strip_fragments: bool = False,
) -> InputBatch:
    """Read a UTF-8 text/CSV file and return validated entries and statistics."""
    input_path = Path(path).expanduser()
    try:
        with input_path.open("r", encoding="utf-8-sig", errors="strict", newline="") as handle:
            return load_stream(
                handle,
                input_format=input_format,
                url_column=url_column,
                deduplicate=deduplicate,
                normalize_hostnames=normalize_hostnames,
                strip_fragments=strip_fragments,
            )
    except (OSError, UnicodeError) as exc:
        raise InputFileError(f"cannot read {input_path}: {exc}") from exc


def batch_from_url(
    url: str,
    *,
    deduplicate: bool = False,
    normalize_hostnames: bool = False,
    strip_fragments: bool = False,
) -> InputBatch:
    """Create an input batch from one command-line URL."""
    return batch_from_lines(
        [(1, url)],
        deduplicate=deduplicate,
        normalize_hostnames=normalize_hostnames,
        strip_fragments=strip_fragments,
    )
