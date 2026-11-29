"""Example entry-point exporter; it writes only redacted ScanResult fields."""

from __future__ import annotations

import csv
import os
import tempfile
from pathlib import Path
from typing import Mapping, Sequence

from http_status_mapper.models import ScanResult


def export_report(
    path: Path,
    results: Sequence[ScanResult],
    summary: Mapping[str, object],
    metadata: Mapping[str, object],
) -> None:
    """Export a small TSV using the documented ReportExporter call contract."""
    del summary, metadata
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
            writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
            writer.writerow(("input_line", "original_url", "status_code", "response_time_ms"))
            for result in results:
                writer.writerow(
                    (
                        result.input_line,
                        result.original_url,
                        result.status_code,
                        result.response_time_ms,
                    )
                )
        os.replace(temporary, path)
    except BaseException:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        raise
