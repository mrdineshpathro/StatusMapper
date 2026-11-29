import csv
import hashlib
import json
from pathlib import Path

from http_status_mapper.models import ScanResult
from http_status_mapper.output import (
    FIELDNAMES,
    REPORT_SCHEMA_VERSION,
    CsvStreamWriter,
    JsonlStreamWriter,
    write_csv,
    write_full_report_json,
    write_json,
    write_sha256,
)
from http_status_mapper.report_schema import load_report


def _results() -> list[ScanResult]:
    return [
        ScanResult(
            input_line=2,
            original_url="https://example.test/health",
            status_code=200,
            response_time_ms=12.345,
            final_url="https://example.test/health",
            redirect_count=0,
            error_type=None,
            error=None,
            response_headers={"content-type": "text/plain"},
            request_method="GET",
            http_version="HTTP/1.1",
            expected=True,
        ),
        ScanResult(
            input_line=3,
            original_url="bad input",
            status_code=None,
            response_time_ms=None,
            final_url=None,
            redirect_count=0,
            error_type="invalid_url",
            error="URL scheme must be http or https",
        ),
    ]


def test_csv_and_json_share_fields_and_create_parent_directories(tmp_path: Path) -> None:
    csv_path = tmp_path / "nested" / "scan.csv"
    json_path = tmp_path / "nested" / "scan.json"
    results = _results()

    write_csv(csv_path, results)
    write_json(json_path, results)

    with csv_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        csv_rows = list(reader)
        assert tuple(reader.fieldnames or ()) == FIELDNAMES
    json_rows = json.loads(json_path.read_text(encoding="utf-8"))

    assert len(csv_rows) == len(json_rows) == 2
    assert list(json_rows[0]) == list(FIELDNAMES)
    assert csv_rows[0]["status_code"] == "200"
    assert json_rows[0]["status_code"] == 200
    assert json_rows[1]["error_type"] == "invalid_url"
    assert json_rows[1]["status_code"] is None
    assert json_rows[0]["response_headers"] == {"content-type": "text/plain"}
    assert json.loads(csv_rows[0]["response_headers"]) == {"content-type": "text/plain"}
    assert csv_rows[0]["original_url"] == json_rows[0]["original_url"]


def test_csv_stream_writer_publishes_incremental_rows_atomically(tmp_path: Path) -> None:
    results = _results()
    output_path = tmp_path / "streamed.csv"
    writer = CsvStreamWriter(output_path)
    writer.append(results[1])
    assert not output_path.exists()
    writer.append(results[0])
    writer.finish()

    with output_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["input_line"] for row in rows] == ["3", "2"]
    assert rows[0]["error_type"] == "invalid_url"
    assert not list(tmp_path.glob(".streamed.csv.*.tmp"))


def test_synthetic_sample_report_has_auditable_schema() -> None:
    report_path = Path(__file__).resolve().parents[1] / "examples" / "sample_report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["schema_version"] == REPORT_SCHEMA_VERSION
    assert report["metadata"]["complete"] is True
    assert report["metadata"]["interrupted"] is False
    assert report["metadata"]["result_fields"] == list(FIELDNAMES)
    assert report["metadata"]["tool_version"] == "1.2.0"
    assert report["metadata"]["run_id"]
    assert report["metadata"]["started_at"].endswith("Z")
    assert report["metadata"]["finished_at"].endswith("Z")
    assert report["summary"]["p90_ms"] is not None
    assert report["summary"]["p95_ms"] is not None
    assert len(report["results"]) == report["summary"]["completed_requests"]
    assert all(set(FIELDNAMES) == set(result) for result in report["results"])
    loaded = load_report(report_path)
    assert loaded.schema_version == REPORT_SCHEMA_VERSION
    assert len(loaded.results) == len(report["results"])


def test_jsonl_streaming_full_report_and_checksum(tmp_path: Path) -> None:
    results = _results()
    jsonl_path = tmp_path / "scan.jsonl"
    writer = JsonlStreamWriter(jsonl_path)
    writer.append(results[0])
    writer.append(results[1])
    writer.finish({"http_responses": 1}, {"run_id": "run-1"})
    lines = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()]
    assert [line["type"] for line in lines] == ["result", "result", "summary"]
    assert lines[-1]["metadata"]["run_id"] == "run-1"

    report_path = tmp_path / "report.json"
    write_full_report_json(report_path, results, {"p95_ms": 12.345}, {"run_id": "run-1"})
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["metadata"]["run_id"] == "run-1"
    assert report["summary"]["p95_ms"] == 12.345
    assert len(report["results"]) == 2

    checksum = write_sha256(report_path)
    expected = hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert checksum.read_text(encoding="utf-8").startswith(expected)


def test_selected_columns_keep_user_order_and_json_can_be_compact(tmp_path: Path) -> None:
    fields = ("status_code", "original_url")
    csv_path = tmp_path / "selected.csv"
    json_path = tmp_path / "selected.json"
    report_path = tmp_path / "selected-report.json"
    results = _results()

    write_csv(csv_path, results, fields=fields)
    write_json(json_path, results, fields=fields, compact=True)
    write_full_report_json(
        report_path,
        results,
        {"http_responses": 1},
        {"run_id": "compact-run", "result_fields": list(fields)},
        fields=fields,
        compact=True,
    )

    with csv_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        assert tuple(reader.fieldnames or ()) == fields
        rows = list(reader)
    assert rows[0]["status_code"] == "200"
    compact_json = json_path.read_text(encoding="utf-8")
    assert compact_json.startswith("[{")
    assert list(json.loads(compact_json)[0]) == list(fields)
    envelope = json.loads(report_path.read_text(encoding="utf-8"))
    assert envelope["schema_version"] == REPORT_SCHEMA_VERSION
    assert list(envelope["results"][0]) == list(fields)
