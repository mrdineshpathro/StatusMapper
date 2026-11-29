import json

from http_status_mapper.logging_utils import configure_logging


def test_json_logging_emits_only_allowlisted_metadata(capsys) -> None:
    logger = configure_logging("info")
    logger.info(
        "request to https://user:secret@example.test/?token=private",
        extra={
            "event": "request_retry",
            "attempt": 1,
            "reason": "network_error",
            "url": "https://user:secret@example.test/",
            "header_value": "Bearer private",
        },
    )

    output = capsys.readouterr().err.strip()
    payload = json.loads(output)

    assert payload["event"] == "request_retry"
    assert payload["attempt"] == 1
    assert payload["reason"] == "network_error"
    assert "secret" not in output
    assert "private" not in output
    assert "example.test" not in output
    assert "url" not in payload
    assert "header_value" not in payload
    configure_logging("off")
