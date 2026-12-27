"""
urls.py — URL scheme allowlist for rendered links
=================================================
Stored capture URLs are rendered inside <a href> attributes in the dashboard
and in exported HTML reports. Jinja2 autoescaping prevents HTML injection, but
it does not constrain URL schemes: a stored value such as
"javascript:alert(1)" is valid HTML in an href and executes when clicked.

This helper allows only absolute http/https URLs that have a host. It is
registered as a Jinja2 filter and templates use it before emitting an href.
"""

from urllib.parse import urlparse

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_MAX_URL_LENGTH = 2048


def is_http_url(value: object) -> bool:
    """Return True only for absolute http/https URLs with a non-empty host.

    Rejects javascript:, data:, vbscript:, file:, protocol-relative URLs,
    URLs without a host, and values containing control characters that
    browsers strip before URL parsing (a possible scheme obfuscation trick).
    """
    if not isinstance(value, str):
        return False

    candidate = value.strip()
    if not candidate or len(candidate) > _MAX_URL_LENGTH:
        return False

    # Browsers remove tab/newline/CR characters before parsing; rejecting
    # control characters blocks obfuscated schemes such as "java\nscript:".
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in candidate):
        return False

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return False

    return parsed.scheme.lower() in _ALLOWED_SCHEMES and bool(parsed.netloc)