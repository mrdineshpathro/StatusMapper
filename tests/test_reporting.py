from http_status_mapper.html_report import render_html_report
from http_status_mapper.markdown_report import render_markdown_summary
from http_status_mapper.models import RedirectHop, ScanReport, ScanResult
from http_status_mapper.reporting import build_summary, filter_results


def _result(line: int, url: str, status: int | None, elapsed: float | None, **kwargs) -> ScanResult:
    return ScanResult(
        input_line=line,
        original_url=url,
        status_code=status,
        response_time_ms=elapsed,
        final_url=kwargs.get("final_url", url if status is not None else None),
        redirect_count=kwargs.get("redirect_count", 0),
        error_type=kwargs.get("error_type"),
        error=kwargs.get("error"),
        response_headers=kwargs.get("response_headers", {}),
    )


def test_filters_and_sorting_apply_to_display_list_only() -> None:
    results = [
        _result(1, "https://b.example/", 404, 20.0),
        _result(2, "https://a.example/", 200, 1500.0, redirect_count=1),
        _result(3, "https://c.example/", None, 5.0, error_type="timeout", error="timed out"),
    ]

    selected = filter_results(
        results,
        status_classes={"4xx"},
        only_errors=True,
        sort_by="url",
    )

    assert selected == [results[0]]
    assert len(results) == 3
    assert filter_results(results, only_redirects=True) == [results[1]]
    assert filter_results(results, only_slow=True, slow_threshold_ms=1000) == [results[1]]
    assert filter_results(results, only_errors=True) == [results[0], results[2]]


def test_summary_includes_time_statistics_slowest_and_error_categories() -> None:
    results = [
        _result(1, "https://a.example/", 200, 10.0),
        _result(2, "https://b.example/", 503, 40.0),
        _result(3, "https://c.example/", None, 30.0, error_type="timeout", error="timed out"),
    ]
    report = ScanReport(
        results=results,
        valid_count=3,
        completed_count=3,
        duplicates_found=1,
        duplicates_skipped=1,
        elapsed_seconds=0.5,
    )

    summary = build_summary(results, report)

    assert summary["minimum_ms"] == 10.0
    assert summary["maximum_ms"] == 40.0
    assert summary["average_ms"] == 80 / 3
    assert summary["median_ms"] == 30.0
    assert summary["p90_ms"] == 40.0
    assert summary["p95_ms"] == 40.0
    assert summary["host_groups"]["a.example"]["status_counts"] == {200: 1}
    assert summary["status_class_groups"]["5xx"]["count"] == 1
    assert summary["status_counts"] == {200: 1, 503: 1}
    assert summary["error_counts"] == {"timeout": 1}
    assert summary["slowest"][0]["original_url"] == "https://b.example/"


def test_html_escapes_urls_errors_and_response_headers() -> None:
    malicious = _result(
        1,
        'https://example.test/?q="<script>alert(1)</script>',
        None,
        1.0,
        error_type="network_error",
        error='<img src=x onerror="alert(1)">',
        response_headers={"content-type": '<svg onload="alert(1)">'},
    )
    report = ScanReport(
        results=[malicious],
        valid_count=1,
        completed_count=1,
        duplicates_found=0,
        duplicates_skipped=0,
        elapsed_seconds=0.1,
    )
    summary = build_summary([malicious], report)

    document = render_html_report([malicious], summary, theme="light")

    assert "color-scheme:light" in document
    assert "<script>alert(1)</script>" not in document
    assert "<img src=x onerror=" not in document
    assert r"\u003cscript\u003e" in document
    assert r"\u003cimg" in document
    assert "Previous page" in document
    assert "Next page" in document
    assert 'aria-live="polite"' in document
    assert "Results by hostname" in document
    assert "Slowest timed URLs" in document
    assert "Effective non-sensitive scan settings" in document
    assert "External libraries" not in document


def test_html_shows_redirect_hops_and_explicit_timing_availability() -> None:
    result = ScanResult(
        input_line=1,
        original_url="https://example.test/start",
        status_code=200,
        response_time_ms=50.0,
        final_url="https://example.test/done",
        redirect_count=1,
        error_type=None,
        error=None,
        redirect_hops=[
            RedirectHop(
                source_url="https://example.test/start",
                status_code=302,
                destination_url="https://example.test/done",
                cross_host=False,
            )
        ],
        dns_time_ms=1.2,
        connection_time_ms=2.4,
        tls_time_ms=None,
        time_to_first_byte_ms=7.0,
    )
    report = ScanReport([result], 1, 1, 0, 0, 0.05)
    document = render_html_report([result], build_summary([result], report))

    assert "Redirect chain" in document
    assert "DNS/setup/TLS/TTFB" in document
    assert "HTTP ${hop.status_code}" in document
    assert "item.tls_time_ms" in document


def test_html_marks_interrupted_runs_incomplete() -> None:
    document = render_html_report(
        [],
        {"status_counts": {}, "status_class_groups": {}, "host_groups": {}},
        metadata={"complete": False, "interrupted": True},
    )
    assert "Completion: incomplete" in document
    assert "Incomplete run:</strong> interrupted" in document


def test_markdown_summary_is_github_ready_and_does_not_expand_url_rows() -> None:
    summary = {
        "http_responses": 2,
        "completed_requests": 2,
        "valid_requests": 2,
        "invalid_urls": 0,
        "other_errors": 0,
        "expected_count": 2,
        "unexpected_count": 0,
        "p90_ms": 18.2,
        "p95_ms": 20.1,
        "elapsed_seconds": 0.2,
        "status_counts": {200: 2},
        "error_counts": {},
    }
    metadata = {
        "run_id": "run-42",
        "tool_version": "1.3.0",
        "started_at": "2026-11-29T00:00:00Z",
        "finished_at": "2026-11-29T00:00:01Z",
        "complete": True,
        "project_label": "CHG-42",
    }

    markdown = render_markdown_summary(summary, metadata)
    assert markdown.startswith("# HTTP Status Mapper — CHG\\-42")
    assert "| Code | Count |" in markdown
    assert "| 200 | 2 |" in markdown
    assert "run-42" in markdown
    assert "https://" not in markdown


def test_markdown_escapes_untrusted_project_labels_without_emitting_links() -> None:
    markdown = render_markdown_summary(
        {"status_counts": {}, "error_counts": {}},
        {"project_label": "`[click](https://attacker.example)|"},
    )
    assert "https://" not in markdown
    assert "[click]" not in markdown
    assert "|" not in markdown.splitlines()[0].split("—", 1)[-1]
    assert "&#58;" in markdown
