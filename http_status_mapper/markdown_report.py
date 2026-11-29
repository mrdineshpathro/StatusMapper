"""Minimal Markdown summaries suitable for GitHub issues and pull requests."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Mapping

from .output import _atomic_write
from .redaction import redact_text


def _plain_text(value: object) -> str:
    """Escape user-controlled inline text so it cannot add Markdown structure/links."""
    text = " ".join(str(value).split())
    text = html.escape(text, quote=False).replace("|", "&#124;")
    for character in "\\`*_{}[]()#+-.!":
        text = text.replace(character, f"\\{character}")
    # Prevent GitHub's bare-URL autolinker from turning labels into links.
    return text.replace(":", "&#58;").replace("/", "&#47;")


def _code_text(value: object) -> str:
    """Render escaped inline metadata in an HTML code element."""
    text = " ".join(str(value).split())
    return f"<code>{html.escape(text, quote=True).replace('|', '&#124;')}</code>"


def render_markdown_summary(summary: Mapping[str, object], metadata: Mapping[str, object]) -> str:
    """Render a URL-free summary with stable, review-friendly Markdown tables."""
    project_label = metadata.get("project_label")
    title = (
        f"HTTP Status Mapper — {_plain_text(redact_text(str(project_label)))}"
        if project_label
        else "HTTP Status Mapper summary"
    )
    status_counts = summary.get("status_counts", {})
    error_counts = summary.get("error_counts", {})
    interrupted = bool(metadata.get("interrupted"))
    duration_exceeded = bool(metadata.get("duration_exceeded"))
    complete = metadata.get("complete", not (interrupted or duration_exceeded)) is not False
    complete = complete and not interrupted and not duration_exceeded
    lines = [
        f"# {title}",
        "",
        f"- Run ID: {_code_text(metadata.get('run_id', 'n/a'))}",
        f"- Tool version: {_code_text(metadata.get('tool_version', 'n/a'))}",
        f"- Started (UTC): {_code_text(metadata.get('started_at', 'n/a'))}",
        f"- Finished (UTC): {_code_text(metadata.get('finished_at', 'n/a'))}",
        f"- Completion: **{'complete' if complete else 'incomplete'}**",
        "",
        "## Overview",
        "",
        "| Measure | Value |",
        "|---|---:|",
        f"| HTTP responses | {summary.get('http_responses', 0)} |",
        f"| Completed requests | {summary.get('completed_requests', 0)} / {summary.get('valid_requests', 0)} |",
        f"| Invalid inputs | {summary.get('invalid_urls', 0)} |",
        f"| Errors | {summary.get('other_errors', 0)} |",
        f"| Expected / unexpected | {summary.get('expected_count', 0)} / {summary.get('unexpected_count', 0)} |",
        f"| p90 response time | {_format_ms(summary.get('p90_ms'))} |",
        f"| p95 response time | {_format_ms(summary.get('p95_ms'))} |",
        f"| Duration | {_format_seconds(summary.get('elapsed_seconds'))} |",
        "",
        "## Status codes",
        "",
        "| Code | Count |",
        "|---:|---:|",
    ]
    if isinstance(status_counts, Mapping) and status_counts:
        lines.extend(
            f"| {code} | {count} |"
            for code, count in sorted(status_counts.items(), key=lambda pair: str(pair[0]))
        )
    else:
        lines.append("| — | 0 |")
    lines.extend(["", "## Error categories", "", "| Category | Count |", "|---|---:|"])
    if isinstance(error_counts, Mapping) and error_counts:
        lines.extend(
            f"| {_code_text(redact_text(str(name)))} | {count} |"
            for name, count in sorted(error_counts.items(), key=lambda pair: str(pair[0]))
        )
    else:
        lines.append("| — | 0 |")
    if interrupted or duration_exceeded or not complete:
        lines.extend(
            [
                "",
                "> **Incomplete run:** some requests did not finish. See the report metadata and checkpoint, if configured.",
            ]
        )
    lines.append("")
    return "\n".join(lines)


def write_markdown_summary(
    path: str | Path,
    summary: Mapping[str, object],
    metadata: Mapping[str, object],
) -> None:
    """Atomically publish a GitHub-friendly Markdown summary."""
    document = render_markdown_summary(summary, metadata)
    _atomic_write(path, lambda handle: handle.write(document))


def _format_ms(value: object) -> str:
    return f"{float(value):.2f} ms" if isinstance(value, (int, float)) else "n/a"


def _format_seconds(value: object) -> str:
    return f"{float(value):.2f} s" if isinstance(value, (int, float)) else "n/a"
