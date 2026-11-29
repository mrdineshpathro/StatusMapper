from io import StringIO
from pathlib import Path

import pytest

from http_status_mapper.input import (
    InputFileError,
    batch_from_url,
    load_input,
    load_stream,
    normalize_hostname,
    validate_url,
)
from http_status_mapper.redaction import redact_text, redact_values


def test_load_input_ignores_comments_blanks_and_reports_invalid_lines(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text(
        "  # comment\n\nhttps://example.com/\nftp://example.com/file\nnot-a-url\n",
        encoding="utf-8",
    )

    batch = load_input(source)
    entries = batch.entries

    assert batch.duplicates_found == 0
    assert [entry.original_url for entry in entries] == [
        "https://example.com/",
        "ftp://example.com/file",
        "not-a-url",
    ]
    assert entries[0].is_valid
    assert entries[0].line_number == 3
    assert entries[1].validation_error == "URL scheme must be http or https"
    assert entries[2].validation_error == "URL scheme must be http or https"


def test_input_whitespace_is_not_silently_trimmed_into_a_valid_target(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text(
        "https://example.com/\n  https://example.com/  \nhttps://EXAMPLE.com/\n",
        encoding="utf-8",
    )

    batch = load_input(
        source,
        deduplicate=False,
        normalize_hostnames=True,
        strip_fragments=True,
    )
    entries = batch.entries

    assert batch.duplicates_found == 1
    assert batch.duplicates_skipped == 0
    assert entries[1].request_url == "  https://example.com/  "
    assert not entries[1].is_valid
    assert entries[1].line_number == 2
    assert "whitespace" in (entries[1].validation_error or "")
    assert entries[1].quality_warnings == (
        "leading or trailing whitespace; this entry was not changed",
    )
    assert [entry.line_number for entry in entries] == [1, 2, 3]


def test_idn_normalization_uses_strict_idna2008_without_transitional_mappings() -> None:
    assert normalize_hostname("bücher.example") == "xn--bcher-kva.example"
    assert normalize_hostname("faß.de") == "xn--fa-hia.de"
    assert normalize_hostname("a\u200b.example") is None

    unicode_host = batch_from_url("https://faß.de/health").entries[0]
    assert unicode_host.is_valid
    assert unicode_host.request_url == "https://faß.de/health"
    assert unicode_host.host == "xn--fa-hia.de"

    valid = batch_from_url("https://bücher.example/health", normalize_hostnames=True).entries[0]
    invalid = batch_from_url("https://a\u200b.example/health", normalize_hostnames=True).entries[0]
    assert valid.request_url == "https://xn--bcher-kva.example/health"
    assert valid.is_valid
    assert not invalid.is_valid
    assert invalid.request_url == invalid.original_url
    assert "hostname is invalid" in (invalid.validation_error or "")


def test_optional_normalization_changes_request_identity_but_preserves_original_url() -> None:
    batch = load_stream(
        StringIO(
            "https://EXAMPLE.com./health?mode=full#section\n"
            "https://example.com/health?mode=full#other\n"
        ),
        deduplicate=True,
        normalize_hostnames=True,
        strip_fragments=True,
    )

    assert batch.duplicates_found == 1
    assert batch.duplicates_skipped == 1
    entry = batch.entries[0]
    assert entry.original_url == "https://EXAMPLE.com./health?mode=full#section"
    assert entry.request_url == "https://example.com/health?mode=full"
    assert entry.normalized_url == "https://example.com/health?mode=full"


def test_duplicates_are_counted_even_when_kept(tmp_path: Path) -> None:
    source = tmp_path / "urls.txt"
    source.write_text("https://example.com/\nhttps://example.com/\n", encoding="utf-8")

    batch = load_input(source)

    assert len(batch.entries) == 2
    assert batch.duplicates_found == 1
    assert batch.duplicates_skipped == 0


def test_duplicate_preview_is_bounded_while_all_duplicates_are_fingerprinted() -> None:
    stream = StringIO("https://example.com/\n" * 20)

    batch = load_stream(stream, deduplicate=True)

    assert batch.duplicates_found == 19
    assert batch.duplicates_skipped == 19
    assert len(batch.duplicate_entries) == 5
    assert len(batch.duplicate_fingerprint) == 64


def test_csv_input_uses_configurable_url_column() -> None:
    stream = StringIO("name,target\nhome,https://example.com/\nhealth,not-a-url\n")

    batch = load_stream(stream, input_format="csv", url_column="target")

    assert [entry.original_url for entry in batch.entries] == [
        "https://example.com/",
        "not-a-url",
    ]
    assert [entry.line_number for entry in batch.entries] == [2, 3]
    assert batch.valid_count == 1
    assert batch.invalid_count == 1


def test_csv_missing_column_and_empty_stdin_are_reported() -> None:
    with pytest.raises(InputFileError, match="no URL column"):
        load_stream(StringIO("name,href\nexample,https://example.com\n"), input_format="csv")
    with pytest.raises(InputFileError, match="empty or has no header"):
        load_stream(StringIO(""), input_format="csv")


def test_malformed_csv_and_invalid_utf8_are_reported(tmp_path: Path) -> None:
    with pytest.raises(InputFileError, match="cannot parse CSV"):
        load_stream(StringIO('url\n"unterminated\n'), input_format="csv")

    invalid_utf8 = tmp_path / "invalid.txt"
    invalid_utf8.write_bytes(b"https://example.com/\n\xff")
    with pytest.raises(InputFileError, match="cannot read"):
        load_input(invalid_utf8)


def test_stdin_and_single_url_sources() -> None:
    stdin_batch = load_stream(StringIO("# note\nhttps://example.com/\n"))
    url_batch = batch_from_url("https://example.org/health")

    assert stdin_batch.valid_count == 1
    assert url_batch.entries[0].request_url == "https://example.org/health"
    assert url_batch.entries[0].line_number == 1


def test_url_output_redacts_userinfo_and_sensitive_query_values() -> None:
    batch = batch_from_url("https://alice:password@example.com/?access_token=secret&topic=docs")
    entry = batch.entries[0]

    assert not entry.is_valid
    assert entry.original_url == (
        "https://[REDACTED]@example.com/?access_token=%5BREDACTED%5D&topic=docs"
    )
    assert "password" not in entry.original_url
    assert "secret" not in entry.original_url
    assert "password" in entry.request_url
    assert redact_text(entry.original_url) == entry.original_url


def test_diagnostic_redaction_handles_bearer_and_common_api_key_names() -> None:
    assert redact_text("Authorization: Bearer header-secret") == "Authorization: [REDACTED]"
    assert redact_text("apikey=key-secret") == "apikey=[REDACTED]"
    assert redact_text("/reports/run_token=path-secret.jsonl") == "/reports/run_token=[REDACTED]"
    assert "raw-secret" not in redact_text(
        "https://example.com/?AWSAccessKeyId=raw-secret&public=ok"
    )
    encoded = redact_values(
        "request failed at https://example.com/?x=Bearer%20private", ["Bearer private"]
    )
    assert "Bearer%20private" not in encoded


def test_input_quality_warnings_cover_credentials_fragments_and_nondefault_ports() -> None:
    batch = load_stream(
        StringIO(
            "https://user:private@example.test:8443/health#section\n"
            "https://example.test:8443/health#section\n"
        )
    )
    credential_url, valid_url = batch.entries

    assert not credential_url.is_valid
    assert credential_url.line_number == 1
    assert "private" not in credential_url.original_url
    assert any("credentials" in warning for warning in credential_url.quality_warnings)
    assert any("non-default port 8443" in warning for warning in credential_url.quality_warnings)
    assert any("fragments" in warning for warning in credential_url.quality_warnings)
    assert valid_url.is_valid
    assert valid_url.line_number == 2
    assert any("non-default port 8443" in warning for warning in valid_url.quality_warnings)
    assert any("fragments" in warning for warning in valid_url.quality_warnings)


def test_validate_url_rejects_non_http_and_embedded_credentials() -> None:
    assert validate_url("file:///tmp/data")[1] == "URL scheme must be http or https"
    assert (
        validate_url("https://user:secret@example.com/")[1]
        == "credentials embedded in URLs are not supported"
    )
    assert validate_url("https://example.com:99999/")[1].startswith("malformed URL:")
    assert validate_url("https://example.com/a b")[1].startswith("URL contains whitespace")
    assert validate_url("https://Example.com./")[0] == "example.com"
    assert validate_url("https://bücher.example/")[0] == "xn--bcher-kva.example"
    assert validate_url("http://[2001:db8::1]/")[0] == "2001:db8::1"


def test_input_read_error_is_clear(tmp_path: Path) -> None:
    missing = tmp_path / "missing.txt"

    with pytest.raises(InputFileError, match="cannot read"):
        load_input(missing)
