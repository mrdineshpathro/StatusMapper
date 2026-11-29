"""CSV, JSON, JSON Lines, report envelopes, and checksums."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import tempfile
import textwrap
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Iterable, TextIO

from .models import ScanResult

REPORT_SCHEMA_VERSION = 1
FIELDNAMES = (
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
)


def result_record(result: ScanResult, fields: Iterable[str] | None = None) -> dict[str, object]:
    """Convert a result to the canonical JSON representation or an ordered projection."""
    record = asdict(result)
    if fields is None:
        return record
    return {field: record[field] for field in fields}


def _atomic_write(
    path: str | Path,
    writer_callback: Callable[[TextIO], None],
    *,
    newline: str | None = None,
) -> None:
    destination = Path(path).expanduser()
    temporary_path: Path | None = None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline=newline,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            writer_callback(handle)
        os.replace(temporary_path, destination)
    except BaseException:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _csv_record(result: ScanResult, fields: Iterable[str] | None = None) -> dict[str, object]:
    record = result_record(result, fields)
    for field in ("response_headers", "warnings", "redirect_hops"):
        if field not in record:
            continue
        value = record[field]
        record[field] = json.dumps(value, ensure_ascii=False, sort_keys=True) if value else ""
    return record


def write_csv(
    path: str | Path,
    results: Iterable[ScanResult],
    *,
    fields: Iterable[str] | None = None,
) -> None:
    """Write results as UTF-8 CSV; structured fields are JSON in one cell."""
    columns = tuple(fields) if fields is not None else FIELDNAMES

    def write(handle: TextIO) -> None:
        output = csv.DictWriter(handle, fieldnames=columns, extrasaction="raise")
        output.writeheader()
        output.writerows(_csv_record(result, columns) for result in results)

    _atomic_write(path, write, newline="")


class CsvStreamWriter:
    """Incrementally stage CSV rows, then atomically publish the completed file."""

    def __init__(self, path: str | Path, fields: Iterable[str] | None = None) -> None:
        self.destination = Path(path).expanduser()
        self.fieldnames = tuple(fields) if fields is not None else FIELDNAMES
        self.temporary_path: Path | None = None
        self.handle: TextIO | None = None
        self.closed = False
        self.destination.parent.mkdir(parents=True, exist_ok=True)
        self.handle = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            prefix=f".{self.destination.name}.",
            suffix=".tmp",
            dir=self.destination.parent,
            delete=False,
        )
        self.temporary_path = Path(self.handle.name)
        self.writer = csv.DictWriter(self.handle, fieldnames=self.fieldnames, extrasaction="raise")
        try:
            self.writer.writeheader()
            self.handle.flush()
        except BaseException:
            self.abort()
            raise

    def append(self, result: ScanResult) -> None:
        if self.handle is None or self.closed:
            raise RuntimeError("CSV writer is closed")
        self.writer.writerow(_csv_record(result, self.fieldnames))
        self.handle.flush()

    def finish(self) -> None:
        if self.handle is None or self.closed or self.temporary_path is None:
            raise RuntimeError("CSV writer is closed")
        try:
            self.handle.flush()
            self.handle.close()
            self.handle = None
            os.replace(self.temporary_path, self.destination)
            self.closed = True
        except BaseException:
            self.abort()
            raise

    def abort(self) -> None:
        if self.handle is not None:
            try:
                self.handle.close()
            finally:
                self.handle = None
        if self.temporary_path is not None:
            try:
                self.temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        self.closed = True


def _write_json_array(
    handle: TextIO,
    results: Iterable[ScanResult],
    *,
    fields: Iterable[str] | None = None,
    compact: bool = False,
) -> None:
    if compact:
        handle.write("[")
        for index, result in enumerate(results):
            if index:
                handle.write(",")
            handle.write(
                json.dumps(
                    result_record(result, fields),
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                )
            )
        handle.write("]\n")
        return
    first = True
    for result in results:
        if first:
            handle.write("[\n")
        else:
            handle.write(",\n")
        encoded = json.dumps(
            result_record(result, fields), indent=2, ensure_ascii=False, allow_nan=False
        )
        handle.write(textwrap.indent(encoded, "  "))
        first = False
    handle.write("[]\n" if first else "\n]\n")


def write_json(
    path: str | Path,
    results: Iterable[ScanResult],
    *,
    fields: Iterable[str] | None = None,
    compact: bool = False,
) -> None:
    """Stream a JSON array of result records in compact or pretty form."""
    _atomic_write(
        path, lambda handle: _write_json_array(handle, results, fields=fields, compact=compact)
    )


def write_full_report_json(
    path: str | Path,
    results: Iterable[ScanResult],
    summary: dict[str, object],
    metadata: dict[str, object],
    *,
    fields: Iterable[str] | None = None,
    compact: bool = False,
) -> None:
    """Write a versioned metadata-bearing report envelope while streaming its result array."""

    def write(handle: TextIO) -> None:
        if compact:
            handle.write('{"schema_version":')
            handle.write(str(REPORT_SCHEMA_VERSION))
            handle.write(',"metadata":')
            handle.write(
                json.dumps(metadata, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            )
            handle.write(',"summary":')
            handle.write(
                json.dumps(summary, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            )
            handle.write(',"results":')
            _write_json_array(handle, results, fields=fields, compact=True)
            handle.write("}\n")
            return
        handle.write(f'{{\n  "schema_version": {REPORT_SCHEMA_VERSION},\n  "metadata": ')
        handle.write(json.dumps(metadata, ensure_ascii=False, indent=2, allow_nan=False))
        handle.write(',\n  "summary": ')
        handle.write(json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False))
        handle.write(',\n  "results": ')
        _write_json_array(handle, results, fields=fields)
        handle.write("}\n")

    _atomic_write(path, write)


def write_jsonl(
    path: str | Path,
    results: Iterable[ScanResult],
    *,
    fields: Iterable[str] | None = None,
) -> None:
    """Write one self-describing result object per line."""

    def write(handle: TextIO) -> None:
        for result in results:
            handle.write(
                json.dumps(
                    {"type": "result", **result_record(result, fields)},
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                )
                + "\n"
            )

    _atomic_write(path, write)


class JsonlStreamWriter:
    """Incremental JSON Lines writer using an atomic temporary file."""

    def __init__(self, path: str | Path, fields: Iterable[str] | None = None) -> None:
        self.destination = Path(path).expanduser()
        self.fields = tuple(fields) if fields is not None else None
        self.temporary_path: Path | None = None
        self.handle: TextIO | None = None
        self.closed = False
        self.destination.parent.mkdir(parents=True, exist_ok=True)
        self.handle = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f".{self.destination.name}.",
            suffix=".tmp",
            dir=self.destination.parent,
            delete=False,
        )
        self.temporary_path = Path(self.handle.name)

    def append(self, result: ScanResult) -> None:
        if self.handle is None or self.closed:
            raise RuntimeError("JSON Lines writer is closed")
        self.handle.write(
            json.dumps(
                {"type": "result", **result_record(result, self.fields)},
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            + "\n"
        )
        self.handle.flush()

    def finish(self, summary: dict[str, object], metadata: dict[str, object]) -> None:
        if self.handle is None or self.closed or self.temporary_path is None:
            raise RuntimeError("JSON Lines writer is closed")
        self.handle.write(
            json.dumps(
                {"type": "summary", "summary": summary, "metadata": metadata},
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            + "\n"
        )
        self.handle.flush()
        self.handle.close()
        self.handle = None
        os.replace(self.temporary_path, self.destination)
        self.closed = True

    def abort(self) -> None:
        if self.handle is not None:
            try:
                self.handle.close()
            finally:
                self.handle = None
        if self.temporary_path is not None:
            try:
                self.temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        self.closed = True


def write_sha256(path: str | Path) -> Path:
    """Write an adjacent SHA-256 sidecar for a completed report file."""
    source = Path(path)
    digest = hashlib.sha256()
    with source.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    sidecar = source.with_name(source.name + ".sha256")
    text = f"{digest.hexdigest()}  {source.name}\n"
    _atomic_write(sidecar, lambda handle: handle.write(text))
    return sidecar
