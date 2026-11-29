import json
from pathlib import Path

import pytest

from http_status_mapper.models import ScanResult
from http_status_mapper.output import REPORT_SCHEMA_VERSION, write_full_report_json
from http_status_mapper.report_schema import load_report


def _result(**overrides) -> ScanResult:
    record = {
        "input_line": 1,
        "original_url": "https://example.test/health",
        "status_code": 200,
        "response_time_ms": 12.5,
        "final_url": "https://example.test/health",
        "redirect_count": 0,
        "error_type": None,
        "error": None,
    }
    record.update(overrides)
    return ScanResult(**record)


def test_versioned_report_round_trips_through_schema_validator(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    result = _result()
    write_full_report_json(
        path,
        [result],
        {"http_responses": 1},
        {"run_id": "schema-test", "result_fields": ["original_url", "status_code"]},
        fields=("original_url", "status_code"),
    )

    loaded = load_report(path)
    assert loaded.schema_version == REPORT_SCHEMA_VERSION
    assert loaded.metadata["run_id"] == "schema-test"
    assert loaded.results == [{"original_url": result.original_url, "status_code": 200}]


def test_report_validator_rejects_unknown_version_and_malformed_records(tmp_path: Path) -> None:
    path = tmp_path / "invalid.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": REPORT_SCHEMA_VERSION + 1,
                "metadata": {},
                "summary": {},
                "results": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported report schema_version"):
        load_report(path)

    path.write_text(
        json.dumps(
            {
                "schema_version": REPORT_SCHEMA_VERSION,
                "metadata": {},
                "summary": {},
                "results": [{"original_url": "https://example.test", "status_code": 700}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="status_code"):
        load_report(path)


def test_report_validator_rejects_projection_mismatch_duplicate_keys_and_float_overflow(
    tmp_path: Path,
) -> None:
    path = tmp_path / "mismatch.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": REPORT_SCHEMA_VERSION,
                "metadata": {"result_fields": ["original_url", "status_code"]},
                "summary": {},
                "results": [{"original_url": "https://example.test/"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="do not match metadata.result_fields"):
        load_report(path)

    path.write_text(
        '{"schema_version":1,"schema_version":1,"metadata":{},"summary":{},"results":[]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        load_report(path)

    path.write_text(
        '{"schema_version":1,"metadata":{},"summary":{"ratio":1e999},"results":[]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="non-finite JSON number"):
        load_report(path)


def test_report_validator_rejects_nonfinite_json_numbers(tmp_path: Path) -> None:
    path = tmp_path / "nan.json"
    path.write_text(
        '[{"original_url":"https://example.test/","status_code":200,"response_time_ms":NaN}]',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="non-finite JSON number"):
        load_report(path)


def test_legacy_result_array_remains_supported(tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    path.write_text(
        '[{"original_url":"https://example.test/","status_code":204,"error_type":null}]',
        encoding="utf-8",
    )
    report = load_report(path)
    assert report.schema_version is None
    assert report.results[0]["status_code"] == 204
