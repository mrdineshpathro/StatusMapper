"""Redact URL credentials and likely secret query parameters before display/export."""

from __future__ import annotations

import re
from urllib.parse import quote, quote_plus, unquote_plus, urlsplit, urlunsplit

_SENSITIVE_KEY_PARTS = {
    "auth",
    "authorization",
    "credential",
    "credentials",
    "key",
    "jwt",
    "pass",
    "password",
    "passwd",
    "secret",
    "session",
    "sessionid",
    "sig",
    "signature",
    "token",
    "accesskey",
    "apikey",
    "awsaccesskeyid",
    "bearer",
    "clientsecret",
    "privatekey",
}
_URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(?<![a-z0-9])((?:access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|"
    r"awsaccesskeyid|client[_-]?secret|authorization|password|passwd|secret|"
    r"token|signature|session(?:id)?))"
    r"(\s*[:=]\s*)(?:bearer\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)


def _is_sensitive_key(raw_key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", unquote_plus(raw_key).casefold()).strip("_")
    return any(part in _SENSITIVE_KEY_PARTS for part in normalized.split("_"))


def _redact_component(component: str) -> str:
    """Keep query keys and structure but replace values of secret-like keys."""
    pieces = re.split(r"([&;])", component)
    for index in range(0, len(pieces), 2):
        key, separator, _value = pieces[index].partition("=")
        if _is_sensitive_key(key):
            pieces[index] = f"{key}{separator or '='}%5BREDACTED%5D"
    return "".join(pieces)


def redact_url(value: str) -> str:
    """Return a printable URL with userinfo and sensitive query values masked."""
    try:
        # The visible placeholder contains brackets; percent-encode it only while
        # parsing so repeated redaction remains stable, including for IPv6 hosts.
        parse_value = re.sub(r"(?i)(://)\[REDACTED\]@", r"\1%5BREDACTED%5D@", value)
        parsed = urlsplit(parse_value)
        netloc = parsed.netloc
        if "@" in netloc:
            netloc = f"[REDACTED]@{netloc.rsplit('@', 1)[1]}"
        return urlunsplit(
            (
                parsed.scheme,
                netloc,
                parsed.path,
                _redact_component(parsed.query),
                _redact_component(parsed.fragment),
            )
        )
    except (TypeError, ValueError):
        # Malformed URL text is safer not to echo than to risk leaking a secret.
        return "[invalid URL redacted]"


def redact_text(value: str) -> str:
    """Mask URLs and common secret assignments in diagnostic text."""

    def replace_url(match: re.Match[str]) -> str:
        return redact_url(match.group(0))

    cleaned = _SENSITIVE_ASSIGNMENT.sub(r"\1\2[REDACTED]", value)
    return _URL_PATTERN.sub(replace_url, cleaned)


def redact_values(value: str, secrets: list[str] | tuple[str, ...]) -> str:
    """Mask explicitly configured secret values as well as common URL/token patterns."""
    cleaned = redact_text(value)
    for secret in secrets:
        if not secret:
            continue
        tokens = {secret, *(part for part in re.split(r"[\s,;:=]+", secret) if part)}
        for token in tokens:
            variants = {token}
            try:
                encoded_values = (quote(token, safe=""), quote_plus(token, safe=""))
            except UnicodeError:
                encoded_values = ()
            for encoded in encoded_values:
                variants.update({encoded, encoded.lower(), encoded.upper()})
            for variant in variants:
                if variant:
                    cleaned = cleaned.replace(variant, "[REDACTED]")
    return redact_text(cleaned)
