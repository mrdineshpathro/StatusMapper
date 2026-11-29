import shutil
import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp.connector
import pytest
from aiohttp import web

from http_status_mapper.models import InputEntry, ScanConfig
from http_status_mapper.scanner import _certificate_expiry, scan_entries


def _make_test_server_context(tmp_path: Path) -> tuple[ssl.SSLContext, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("OpenSSL command is required for local TLS test certificate generation")
    key = tmp_path / "server.key"
    certificate = tmp_path / "server.crt"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate, key)
    return context, certificate


def _entry(url: str) -> InputEntry:
    return InputEntry(
        index=0,
        line_number=1,
        original_url=url,
        request_url=url,
        host=urlsplit(url).hostname,
    )


@pytest.mark.asyncio
async def test_self_signed_tls_failure_is_categorized_without_disabling_verification(
    aiohttp_server, tmp_path: Path
) -> None:
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app.router.add_get("/", response)
    server_context, _certificate = _make_test_server_context(tmp_path)
    server = await aiohttp_server(app, ssl=server_context)
    url = str(server.make_url("/"))

    report = await scan_entries(
        [_entry(url)],
        ScanConfig(
            verify_tls=True,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
        ),
    )

    result = report.results[0]
    assert result is not None
    assert result.status_code is None
    assert result.error_type == "tls_error"


@pytest.mark.asyncio
async def test_https_to_http_redirect_is_reported_as_warning(
    aiohttp_server, tmp_path: Path, monkeypatch
) -> None:
    destination_app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    destination_app.router.add_get("/final", response)
    destination = await aiohttp_server(destination_app)

    source_app = web.Application()

    async def downgrade(_request: web.Request) -> web.Response:
        raise web.HTTPFound(location=str(destination.make_url("/final")))

    source_app.router.add_get("/downgrade", downgrade)
    server_context, certificate = _make_test_server_context(tmp_path)
    monkeypatch.setattr(
        aiohttp.connector,
        "_SSL_CONTEXT_VERIFIED",
        ssl.create_default_context(cafile=str(certificate)),
    )
    source = await aiohttp_server(source_app, ssl=server_context)
    url = str(source.make_url("/downgrade"))

    report = await scan_entries(
        [_entry(url)],
        ScanConfig(
            verify_tls=True,
            check_cert_expiry=True,
            cert_warning_days=30,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
        ),
    )

    result = report.results[0]
    assert result is not None and result.status_code == 200
    assert result.certificate_expires_at is not None
    assert any("certificate expires" in warning for warning in result.warnings)
    assert any("HTTPS-to-HTTP" in warning for warning in result.warnings)


@pytest.mark.asyncio
async def test_unavailable_optional_certificate_metadata_is_reported(
    aiohttp_server, tmp_path: Path, monkeypatch
) -> None:
    app = web.Application()

    async def response(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app.router.add_get("/", response)
    server_context, certificate = _make_test_server_context(tmp_path)
    monkeypatch.setattr(
        aiohttp.connector,
        "_SSL_CONTEXT_VERIFIED",
        ssl.create_default_context(cafile=str(certificate)),
    )
    server = await aiohttp_server(app, ssl=server_context)
    import http_status_mapper.scanner as scanner

    monkeypatch.setattr(
        scanner, "_certificate_expiry", lambda _response, _config: (None, None, None)
    )
    report = await scan_entries(
        [_entry(str(server.make_url("/")))],
        ScanConfig(
            verify_tls=True,
            check_cert_expiry=True,
            requests_per_second=0,
            per_host_requests_per_second=0,
            retries=0,
        ),
    )

    result = report.results[0]
    assert result is not None and result.status_code == 200
    assert any("metadata unavailable" in warning for warning in result.warnings)


def test_certificate_expiry_reader_returns_only_public_expiry() -> None:
    class FakeSSL:
        def getpeercert(self):
            expires = datetime.now(timezone.utc) + timedelta(days=365)
            return {"notAfter": expires.strftime("%b %d %H:%M:%S %Y GMT")}

    class FakeTransport:
        def get_extra_info(self, _name):
            return FakeSSL()

    class FakeConnection:
        transport = FakeTransport()

    class FakeURL:
        scheme = "https"

    class FakeResponse:
        connection = FakeConnection()
        url = FakeURL()

    expires, days, warning = _certificate_expiry(FakeResponse(), ScanConfig(check_cert_expiry=True))
    assert expires is not None and expires.endswith("Z")
    assert days is not None and days >= 360
    assert warning is None
