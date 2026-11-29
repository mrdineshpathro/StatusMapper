"""Explicit-only entry-point loading for optional report exporters."""

from __future__ import annotations

from importlib import metadata
from pathlib import Path
from typing import Mapping, Protocol, Sequence

from .models import ScanResult

EXPORTER_ENTRY_POINT_GROUP = "http_status_mapper.exporters"


class ReportExporter(Protocol):
    """Callable contract for a third-party report exporter entry point."""

    def __call__(
        self,
        path: Path,
        results: Sequence[ScanResult],
        summary: Mapping[str, object],
        metadata: Mapping[str, object],
    ) -> None: ...


def _registered_exporters():
    try:
        points = metadata.entry_points(group=EXPORTER_ENTRY_POINT_GROUP)
    except TypeError:  # pragma: no cover - compatibility with older importlib.metadata
        all_points = metadata.entry_points()
        points = (
            all_points.select(group=EXPORTER_ENTRY_POINT_GROUP)
            if hasattr(all_points, "select")
            else all_points.get(EXPORTER_ENTRY_POINT_GROUP, ())
        )
    return tuple(points)


def load_exporter(name: str) -> ReportExporter:
    """Load exactly one installed exporter named explicitly on the CLI."""
    if not name or not name.strip():
        raise ValueError("exporter name must be non-empty")
    matches = [point for point in _registered_exporters() if point.name == name]
    if not matches:
        available = sorted(point.name for point in _registered_exporters())
        suffix = f" Installed exporters: {', '.join(available)}" if available else ""
        raise ValueError(f"no installed exporter named {name!r}.{suffix}")
    if len(matches) != 1:
        raise ValueError(f"multiple installed exporters use the name {name!r}")
    exporter = matches[0].load()
    if not callable(exporter):
        raise ValueError(f"exporter {name!r} must be a callable implementing ReportExporter")
    return exporter


def validate_exporter_options(name: str | None, path: str | None) -> None:
    """Validate that an exporter and output path are either both set or both absent."""
    if bool(name) != bool(path):
        raise ValueError("--exporter and --exporter-output must be supplied together")
