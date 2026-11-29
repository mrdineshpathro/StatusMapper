import csv
import json
from pathlib import Path

from http_status_mapper.comparison import (
    compare_records,
    compare_with_json,
    normalize_url_identity,
    write_comparison_csv,
    write_comparison_json,
)
from http_status_mapper.models import ScanResult


def _result(url: str, status: int | None, error_type: str | None = None) -> ScanResult:
    return ScanResult(
        input_line=1,
        original_url=url,
        status_code=status,
        response_time_ms=10.0,
        final_url=url,
        redirect_count=0,
        error_type=error_type,
        error="failed" if error_type else None,
    )


def test_comparison_normalizes_host_and_fragment_but_preserves_path_and_query() -> None:
    assert normalize_url_identity("HTTPS://EXAMPLE.com:443/a?x=1#old") == (
        "https://example.com/a?x=1"
    )
    assert normalize_url_identity("https://example.com/b?x=1") != normalize_url_identity(
        "https://example.com/a?x=1"
    )
    assert normalize_url_identity("https://example.com/a?x=1") != normalize_url_identity(
        "https://example.com/a?x=2"
    )


def test_comparison_reports_changes_added_removed_and_recovery() -> None:
    previous = [
        {"original_url": "https://EXAMPLE.test/health#old", "status_code": 200, "error_type": None},
        {"original_url": "https://example.test/api", "status_code": None, "error_type": "timeout"},
        {"original_url": "https://example.test/gone", "status_code": 404, "error_type": None},
        {"original_url": "https://example.test/flaky", "status_code": 200, "error_type": None},
    ]
    current = [
        {"original_url": "https://example.test/health#new", "status_code": 503, "error_type": None},
        {"original_url": "https://example.test/api", "status_code": 200, "error_type": None},
        {"original_url": "https://example.test/new", "status_code": 201, "error_type": None},
        {
            "original_url": "https://example.test/flaky",
            "status_code": None,
            "error_type": "timeout",
        },
    ]

    comparison = compare_records(current, previous)

    assert comparison["summary"] == {
        "added": 1,
        "removed": 1,
        "status_changed": 1,
        "new_errors": 1,
        "recovered": 1,
    }
    changes = comparison["changes"]
    assert ["status_changed"] in [item["change_types"] for item in changes]
    assert ["recovered"] in [item["change_types"] for item in changes]
    assert ["new_error"] in [item["change_types"] for item in changes]
    assert ["added"] in [item["change_types"] for item in changes]
    assert ["removed"] in [item["change_types"] for item in changes]


def test_compare_json_report_and_export_json_csv(tmp_path: Path) -> None:
    previous_path = tmp_path / "previous.json"
    previous_path.write_text(
        json.dumps(
            [
                {
                    "original_url": "https://example.test/health",
                    "status_code": 200,
                    "error_type": None,
                }
            ]
        ),
        encoding="utf-8",
    )
    comparison = compare_with_json(previous_path, [_result("https://example.test/health", 500)])
    json_path = tmp_path / "compare.json"
    csv_path = tmp_path / "compare.csv"

    write_comparison_json(json_path, comparison)
    write_comparison_csv(csv_path, comparison)

    assert json.loads(json_path.read_text(encoding="utf-8"))["summary"]["status_changed"] == 1
    with csv_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["change_types"] == "status_changed"
    assert rows[0]["previous_status_code"] == "200"
