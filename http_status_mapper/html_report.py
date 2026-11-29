"""Offline, escaped, keyboard-accessible and paginated HTML reporting."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Sequence

from .models import ScanResult
from .output import _atomic_write, result_record
from .redaction import redact_text, redact_url

_THEME_CSS = {
    "dark": ":root{color-scheme:dark;--bg:#0b1220;--panel:#121d2d;--text:#e6edf7;--muted:#9aaac0;--line:#26364b;--accent:#55e6a5;--bad:#ff7272}",
    "light": ":root{color-scheme:light;--bg:#f4f7fb;--panel:#fff;--text:#152033;--muted:#58677b;--line:#d6deea;--accent:#087f5b;--bad:#bd2c2c}",
}


def _display_number(value: object) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def _safe_report_row(result: ScanResult) -> dict[str, object]:
    record = result_record(result)
    for key in ("original_url", "final_url", "normalized_url"):
        value = record.get(key)
        if isinstance(value, str):
            record[key] = redact_url(value)
    if isinstance(record.get("error"), str):
        record["error"] = redact_text(record["error"])
    record["warnings"] = [redact_text(str(item)) for item in record.get("warnings", [])]
    for hop in record.get("redirect_hops", []):
        if not isinstance(hop, dict):
            continue
        for key in ("source_url", "destination_url"):
            value = hop.get(key)
            if isinstance(value, str):
                hop[key] = redact_url(value)
    return record


def render_html_report(
    results: Sequence[ScanResult],
    summary: dict[str, object],
    *,
    theme: str = "dark",
    metadata: dict[str, object] | None = None,
    page_size: int = 100,
) -> str:
    """Render a self-contained HTML report, with only one result page in the DOM."""
    if theme not in _THEME_CSS:
        raise ValueError("HTML theme must be dark or light")
    if not 1 <= page_size <= 1000:
        raise ValueError("HTML page size must be between 1 and 1000")
    metadata = metadata or {}
    status_counts = summary.get("status_counts", {})
    class_counts = summary.get("class_counts", {})
    host_groups = summary.get("host_groups", {})
    class_groups = summary.get("status_class_groups", {})
    assert isinstance(status_counts, dict)
    assert isinstance(class_counts, dict)
    assert isinstance(host_groups, dict)
    assert isinstance(class_groups, dict)

    chart_rows = []
    max_count = max(status_counts.values(), default=1) or 1
    for status, count in status_counts.items():
        width = max(1.0, (count / max_count) * 100.0)
        chart_rows.append(
            '<div class="chart-row"><span>HTTP '
            f'{html.escape(str(status))}</span><div class="track"><div class="bar" '
            f'style="width:{width:.2f}%"></div></div><b>{count}</b></div>'
        )
    if not chart_rows:
        chart_rows.append('<p class="muted">No HTTP responses recorded.</p>')

    cards = []
    for label, key in (
        ("HTTP responses", "http_responses"),
        ("Invalid URLs", "invalid_urls"),
        ("Timeouts", "timeouts"),
        ("Other errors", "other_errors"),
        ("Minimum (ms)", "minimum_ms"),
        ("Median (ms)", "median_ms"),
        ("P90 (ms)", "p90_ms"),
        ("P95 (ms)", "p95_ms"),
        ("Maximum (ms)", "maximum_ms"),
    ):
        cards.append(
            '<div class="card"><span>'
            f"{html.escape(label)}</span><strong>"
            f"{html.escape(_display_number(summary.get(key)))}</strong></div>"
        )

    host_rows = []
    for host, values in sorted(host_groups.items()):
        host_rows.append(
            f'<tr><th scope="row">{html.escape(str(host))}</th>'
            f"<td>{html.escape(json.dumps(values.get('status_counts', {}), sort_keys=True))}</td>"
            f"<td>{html.escape(json.dumps(values.get('error_counts', {}), sort_keys=True))}</td></tr>"
        )
    if not host_rows:
        host_rows.append('<tr><td colspan="3">No hostname-grouped results.</td></tr>')
    class_rows = []
    for status_class, values in class_groups.items():
        class_rows.append(
            f'<tr><th scope="row">{html.escape(str(status_class))}</th>'
            f"<td>{html.escape(str(values.get('count', 0)))}</td>"
            f"<td>{html.escape(json.dumps(values.get('hosts', {}), sort_keys=True))}</td></tr>"
        )

    safe_settings = metadata.get("effective_settings", {})
    settings_json = json.dumps(safe_settings, ensure_ascii=False, sort_keys=True, indent=2)
    scan_metadata = " · ".join(
        f"{label}: {html.escape(str(metadata.get(key) or 'n/a'))}"
        for label, key in (
            ("Run ID", "run_id"),
            ("Tool", "tool_version"),
            ("Started UTC", "started_at"),
            ("Finished UTC", "finished_at"),
            ("Duration", "duration_seconds"),
            ("Project/change label", "project_label"),
        )
    )
    interrupted = bool(metadata.get("interrupted"))
    duration_exceeded = bool(metadata.get("duration_exceeded"))
    complete = metadata.get("complete", not (interrupted or duration_exceeded)) is not False
    complete = complete and not interrupted and not duration_exceeded
    completion_text = "complete" if complete else "incomplete"
    scan_metadata += f" · Completion: {completion_text}"
    incomplete_reasons = []
    if interrupted:
        incomplete_reasons.append("interrupted")
    if duration_exceeded:
        incomplete_reasons.append("maximum duration reached")
    if not complete and not incomplete_reasons:
        incomplete_reasons.append("some requests did not complete")
    incomplete_notice = (
        '<p class="warning" role="status"><strong>Incomplete run:</strong> '
        + html.escape(", ".join(incomplete_reasons))
        + ". Completed results are shown below.</p>"
        if not complete or incomplete_reasons
        else ""
    )
    error_counts = summary.get("error_counts", {})
    error_text = ", ".join(f"{name}: {count}" for name, count in error_counts.items()) or "none"
    slowest_values = summary.get("slowest", [])
    slowest_rows = []
    if isinstance(slowest_values, list):
        for item in slowest_values:
            if not isinstance(item, dict):
                continue
            url = item.get("original_url")
            if not isinstance(url, str):
                continue
            slowest_rows.append(
                f"<tr><td>{html.escape(redact_url(url))}</td>"
                f"<td>{html.escape(_display_number(item.get('response_time_ms')))}</td></tr>"
            )
    if not slowest_rows:
        slowest_rows.append('<tr><td colspan="2">No timed results.</td></tr>')

    rows_json = json.dumps(
        [_safe_report_row(result) for result in results],
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    rows_json = (
        rows_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    settings_json = html.escape(settings_json, quote=True)

    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HTTP Status Mapper report</title>
  <style>
    {_THEME_CSS[theme]}
    *{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}}
    main{{max-width:1280px;margin:0 auto;padding:24px}}h1,h2{{margin:0 0 14px}}h1{{font-size:1.8rem}}h2{{font-size:1.15rem}}
    .muted,.meta{{color:var(--muted)}}.panel{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;margin:16px 0}}
    .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:10px}}.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px}}
    .card span{{display:block;color:var(--muted);font-size:.82rem}}.card strong{{display:block;font-size:1.2rem;margin-top:5px}}
    .chart-row{{display:grid;grid-template-columns:78px 1fr 36px;gap:12px;align-items:center;margin:7px 0}}
    .track{{height:12px;background:var(--bg);border-radius:99px;overflow:hidden}}.bar{{height:100%;background:var(--accent);border-radius:99px}}
    input{{width:min(100%,520px);padding:10px 12px;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--text)}}
    button{{padding:8px 12px;border:1px solid var(--line);border-radius:7px;background:var(--panel);color:var(--text);cursor:pointer}}button:disabled{{opacity:.5;cursor:not-allowed}}
    button:focus-visible,input:focus-visible{{outline:3px solid var(--accent);outline-offset:2px}}
    .table-wrap{{overflow:auto}}table{{width:100%;border-collapse:collapse;min-width:950px}}th,td{{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top;max-width:440px;overflow-wrap:anywhere}}
    th{{background:var(--panel);color:var(--muted)}}td.url{{font-family:ui-monospace,monospace}}.status-label{{font-weight:700}}.warning{{font-weight:600}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
    .controls{{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:12px 0}}.sr-only{{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}}
    @media (prefers-reduced-motion:reduce){{*,*::before,*::after{{scroll-behavior:auto!important;transition:none!important}}}}
  </style>
</head>
<body>
<main>
  <h1>HTTP Status Mapper</h1>
  <p class="meta">Offline scan report · {len(results)} result rows · elapsed {html.escape(_display_number(summary.get("elapsed_seconds")))} seconds</p>
  <p class="meta">{scan_metadata}</p>
  {incomplete_notice}
  <p>Authorization required: only scan URLs you own or have explicit permission to test. Scope controls do not establish authorization.</p>
  <section class="cards" aria-label="Response-time and result summary">{"".join(cards)}</section>
  <section class="panel"><h2>HTTP status counts</h2>{"".join(chart_rows)}</section>
  <section class="panel"><h2>HTTP status classes</h2>
    <table><caption>Completed results grouped by HTTP status class</caption><thead><tr><th scope="col">Class</th><th scope="col">Count</th><th scope="col">Hosts</th></tr></thead><tbody>{"".join(class_rows)}</tbody></table>
  </section>
  <section class="panel"><h2>Results by hostname</h2>
    <table><caption>HTTP status counts and errors grouped by hostname</caption><thead><tr><th scope="col">Hostname</th><th scope="col">Status counts</th><th scope="col">Error counts</th></tr></thead><tbody>{"".join(host_rows)}</tbody></table>
  </section>
  <section class="panel"><h2>Error categories</h2><p>{html.escape(error_text)}</p></section>
  <section class="panel"><h2>Slowest timed URLs</h2>
    <table><caption>Up to five URLs with the longest total scan times</caption><thead><tr><th scope="col">URL (redacted)</th><th scope="col">Time (ms)</th></tr></thead><tbody>{"".join(slowest_rows)}</tbody></table>
  </section>
  <details class="panel"><summary>Effective non-sensitive scan settings</summary><pre>{settings_json}</pre></details>
  <section class="panel" aria-labelledby="results-heading">
    <h2 id="results-heading">Results</h2>
    <label for="search">Search results</label><br>
    <input id="search" type="search" placeholder="Filter URLs, codes, or errors" autocomplete="off">
    <div class="controls" aria-label="Result pagination">
      <button id="previous" type="button">Previous page</button>
      <button id="next" type="button">Next page</button>
      <span id="page-status" aria-live="polite" aria-atomic="true"></span>
    </div>
    <div class="table-wrap"><table id="results-table"><caption>Result rows; status labels include their HTTP code and class</caption>
      <thead><tr>
        <th scope="col">Input line</th><th scope="col">Original URL (redacted)</th><th scope="col">Normalized URL</th>
        <th scope="col">Final URL (redacted)</th><th scope="col">Status and policy</th><th scope="col">Time (ms)</th>
        <th scope="col">Method</th><th scope="col">Protocol</th><th scope="col">Redirects</th>
        <th scope="col">Redirect chain</th><th scope="col">DNS/setup/TLS/TTFB (ms)</th>
        <th scope="col">Warnings</th><th scope="col">Error</th>
      </tr></thead><tbody id="results-body"></tbody>
    </table></div>
  </section>
</main>
<script type="application/json" id="report-data">{rows_json}</script>
<script>
(() => {{
  const data = JSON.parse(document.getElementById('report-data').textContent);
  const pageSize = {page_size};
  const body = document.getElementById('results-body');
  const search = document.getElementById('search');
  const previous = document.getElementById('previous');
  const next = document.getElementById('next');
  const status = document.getElementById('page-status');
  let page = 0;
  function cell(row, value, className) {{
    const element = document.createElement('td');
    if (className) element.className = className;
    element.textContent = value == null ? '' : String(value);
    row.appendChild(element);
  }}
  function filteredRows() {{
    const query = search.value.toLocaleLowerCase();
    if (!query) return data;
    return data.filter(item => Object.values(item).join(' ').toLocaleLowerCase().includes(query));
  }}
  function render() {{
    const filtered = filteredRows();
    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(page, pages - 1);
    body.replaceChildren();
    for (const item of filtered.slice(page * pageSize, (page + 1) * pageSize)) {{
      const row = document.createElement('tr');
      cell(row, item.input_line);
      cell(row, item.original_url, 'url');
      cell(row, item.normalized_url, 'url');
      cell(row, item.final_url, 'url');
      const klass = item.status_code == null ? 'No HTTP response' :
        `HTTP ${{item.status_code}} (${{Math.floor(item.status_code / 100)}}xx)`;
      const policy = item.expected === true ? ' — Expected' : item.expected === false ? ' — Unexpected' : '';
      cell(row, klass + policy, 'status-label');
      cell(row, item.response_time_ms == null ? 'n/a' : Number(item.response_time_ms).toFixed(2));
      cell(row, item.request_method);
      cell(row, item.http_version);
      cell(row, item.redirect_count);
      const chain = (item.redirect_hops || []).map(hop => {{
        const flags = (hop.cross_host ? ' [cross-host]' : '') + (hop.loop_detected ? ' [loop]' : '');
        return `HTTP ${{hop.status_code}} -> ${{hop.destination_url || '(missing Location)'}}${{flags}}`;
      }}).join('; ');
      cell(row, chain);
      const timingValue = value => value == null ? 'n/a' : Number(value).toFixed(2);
      cell(row, `DNS ${{timingValue(item.dns_time_ms)}} / setup ${{timingValue(item.connection_time_ms)}} / TLS ${{timingValue(item.tls_time_ms)}} / TTFB ${{timingValue(item.time_to_first_byte_ms)}}`);
      cell(row, (item.warnings || []).join('; '), 'warning');
      const error = item.error_type ? `${{item.error_type}}: ${{item.error || ''}}` : (item.error || '');
      cell(row, error);
      body.appendChild(row);
    }}
    status.textContent = filtered.length ? `Page ${{page + 1}} of ${{pages}}; showing ${{filtered.length}} matching results` : 'No matching results';
    previous.disabled = page <= 0;
    next.disabled = page >= pages - 1;
  }}
  search.addEventListener('input', () => {{ page = 0; render(); }});
  previous.addEventListener('click', () => {{ page = Math.max(0, page - 1); render(); }});
  next.addEventListener('click', () => {{ page += 1; render(); }});
  render();
}})();
</script>
</body>
</html>
"""
    return document


def write_html_report(
    path: str | Path,
    results: Sequence[ScanResult],
    summary: dict[str, object],
    *,
    theme: str = "dark",
    metadata: dict[str, object] | None = None,
    page_size: int = 100,
) -> None:
    """Atomically write the self-contained, offline HTML report."""
    document = render_html_report(
        results,
        summary,
        theme=theme,
        metadata=metadata,
        page_size=page_size,
    )
    _atomic_write(path, lambda handle: handle.write(document))
