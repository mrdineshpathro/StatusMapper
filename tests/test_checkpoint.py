import json
from pathlib import Path

import pytest

from http_status_mapper.checkpoint import CheckpointError, load_checkpoint, save_checkpoint
from http_status_mapper.input import batch_from_url
from http_status_mapper.models import RedirectHop, ScanConfig, ScanResult


def test_checkpoint_round_trip_stores_redacted_data_only(tmp_path: Path) -> None:
    batch = batch_from_url("https://example.com/?access_token=raw-secret")
    entries = batch.entries
    config = ScanConfig(
        headers=(("Authorization", "Bearer header-secret"),),
        record_headers=("content-type",),
    )
    result = ScanResult(
        input_line=1,
        original_url=entries[0].original_url,
        status_code=200,
        response_time_ms=12.5,
        final_url="https://example.com/?access_token=%5BREDACTED%5D",
        redirect_count=0,
        error_type=None,
        error=None,
        response_headers={"content-type": "text/plain"},
    )
    path = tmp_path / "nested" / "checkpoint.json"

    save_checkpoint(
        path,
        batch=batch,
        config=config,
        entries=entries,
        results_by_index={0: result},
        deduplicate=False,
        max_urls=None,
        input_format="text",
        url_column="url",
    )

    serialized = path.read_text(encoding="utf-8")
    assert "raw-secret" not in serialized
    assert "header-secret" not in serialized
    assert "Authorization" not in serialized
    restored = load_checkpoint(
        path,
        batch=batch,
        config=config,
        entries=entries,
        deduplicate=False,
        max_urls=None,
        input_format="text",
        url_column="url",
    )

    assert restored == {0: result}
    assert (
        json.loads(serialized)["completed"][0]["result"]["original_url"] == entries[0].original_url
    )


def test_checkpoint_round_trips_redirect_hops_and_timings_and_rejects_bad_values(
    tmp_path: Path,
) -> None:
    batch = batch_from_url("https://example.com/start")
    entries = batch.entries
    config = ScanConfig(record_redirect_hops=True, record_timings=True)
    result = ScanResult(
        input_line=1,
        original_url=entries[0].original_url,
        status_code=200,
        response_time_ms=24.0,
        final_url="https://example.com/finish",
        redirect_count=1,
        error_type=None,
        error=None,
        redirect_hops=[
            RedirectHop(
                source_url="https://example.com/start",
                status_code=302,
                destination_url="https://example.com/finish",
                cross_host=False,
            )
        ],
        dns_time_ms=1.0,
        connection_time_ms=2.0,
        tls_time_ms=None,
        time_to_first_byte_ms=7.0,
    )
    path = tmp_path / "checkpoint.json"
    kwargs = {
        "batch": batch,
        "config": config,
        "entries": entries,
        "deduplicate": False,
        "max_urls": None,
        "input_format": "text",
        "url_column": "url",
    }
    save_checkpoint(path, results_by_index={0: result}, **kwargs)
    assert load_checkpoint(path, **kwargs) == {0: result}

    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["completed"][0]["result"]["dns_time_ms"] = -1
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CheckpointError, match="invalid result records"):
        load_checkpoint(path, **kwargs)


def test_resume_rejects_changed_input_and_request_settings(tmp_path: Path) -> None:
    batch = batch_from_url("https://example.com/")
    entries = batch.entries
    config = ScanConfig()
    result = ScanResult(
        input_line=1,
        original_url=entries[0].original_url,
        status_code=200,
        response_time_ms=1.0,
        final_url=entries[0].original_url,
        redirect_count=0,
        error_type=None,
        error=None,
    )
    path = tmp_path / "checkpoint.json"
    common = {
        "config": config,
        "entries": entries,
        "results_by_index": {0: result},
        "deduplicate": False,
        "max_urls": None,
        "input_format": "text",
        "url_column": "url",
    }
    save_checkpoint(path, batch=batch, **common)

    with pytest.raises(CheckpointError, match="input does not match"):
        load_checkpoint(
            path,
            batch=batch_from_url("https://example.org/"),
            config=config,
            entries=entries,
            deduplicate=False,
            max_urls=None,
            input_format="text",
            url_column="url",
        )
    with pytest.raises(CheckpointError, match="request settings"):
        load_checkpoint(
            path,
            batch=batch,
            config=ScanConfig(timeout=5.0),
            entries=entries,
            deduplicate=False,
            max_urls=None,
            input_format="text",
            url_column="url",
        )


def test_checkpoint_preserves_redirect_error_status(tmp_path: Path) -> None:
    batch = batch_from_url("https://example.com/")
    entries = batch.entries
    config = ScanConfig(record_headers=("location",))
    result = ScanResult(
        input_line=1,
        original_url=entries[0].original_url,
        status_code=302,
        response_time_ms=3.0,
        final_url=entries[0].original_url,
        redirect_count=0,
        error_type="redirect_error",
        error="Invalid redirect URL: credentials embedded in URLs are not supported",
        response_headers={"location": "https://example.org/"},
    )
    path = tmp_path / "checkpoint.json"
    save_checkpoint(
        path,
        batch=batch,
        config=config,
        entries=entries,
        results_by_index={0: result},
        deduplicate=False,
        max_urls=None,
        input_format="text",
        url_column="url",
    )

    restored = load_checkpoint(
        path,
        batch=batch,
        config=config,
        entries=entries,
        deduplicate=False,
        max_urls=None,
        input_format="text",
        url_column="url",
    )

    assert restored == {0: result}


def test_resume_sanitizes_tampered_result_values(tmp_path: Path) -> None:
    batch = batch_from_url("https://example.com/")
    entries = batch.entries
    config = ScanConfig(
        headers=(("Authorization", "Bearer header-secret"),),
        record_headers=("location", "content-type"),
    )
    error_result = ScanResult(
        input_line=1,
        original_url=entries[0].original_url,
        status_code=None,
        response_time_ms=1.0,
        final_url="https://example.com/",
        redirect_count=0,
        error_type="network_error",
        error="connection failed",
        response_headers={"location": "https://example.com/"},
    )
    path = tmp_path / "checkpoint.json"
    save_checkpoint(
        path,
        batch=batch,
        config=config,
        entries=entries,
        results_by_index={0: error_result},
        deduplicate=False,
        max_urls=None,
        input_format="text",
        url_column="url",
    )
    payload = json.loads(path.read_text(encoding="utf-8"))
    record = payload["completed"][0]["result"]
    record["final_url"] = "https://example.com/path/header-secret?token=raw-secret"
    record["error"] = "Authorization: Bearer header-secret"
    record["response_headers"] = {
        "location": "https://example.com/?api_key=raw-secret",
        "content-type": "Bearer header-secret",
    }
    path.write_text(json.dumps(payload), encoding="utf-8")

    restored = load_checkpoint(
        path,
        batch=batch,
        config=config,
        entries=entries,
        deduplicate=False,
        max_urls=None,
        input_format="text",
        url_column="url",
    )
    result = restored[0]

    assert result.final_url is not None
    assert "raw-secret" not in result.final_url
    assert "header-secret" not in result.final_url
    assert "token=%5BREDACTED%5D" in result.final_url
    assert "header-secret" not in (result.error or "")
    assert "raw-secret" not in result.response_headers["location"]
    assert "header-secret" not in result.response_headers["content-type"]
