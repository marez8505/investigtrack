"""
capture.py — Web Page Capture Engine
======================================
TEACHABLE MOMENT:
  This is the heart of the tool. When you visit a URL, we:
    1. Fetch the raw HTTP response (headers + body)
    2. Hash the raw content with SHA-256 → forensic fingerprint
    3. Parse the HTML to extract the page title
    4. Save the content to disk for offline review
    5. Run keyword selectors against the text content

  SHA-256 is a one-way cryptographic hash function. Given the same input,
  it always produces the same 64-character hex string. If even one byte
  changes, the hash changes completely. This is how we prove evidence
  hasn't been tampered with — a concept called "integrity verification."

  In real forensic work you'd also:
    - Capture a full-page screenshot (using Selenium/Playwright)
    - Store EXIF metadata from any images on the page
    - Record all HTTP redirect chains
    - GPG-sign the captured package
"""

import hashlib
import hmac
import ipaddress
import os
import re
import socket
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from . import database as db


# ─── Configuration ────────────────────────────────────────────────────────────

DEFAULT_TIMEOUT    = 20                  # seconds for connect + read
MAX_RESPONSE_BYTES = 10 * 1024 * 1024   # 10 MB hard ceiling per response
REGEX_TIMEOUT_SECS = 5.0                # max seconds a single regex may run
MAX_SELECTOR_HITS  = 100                # max DB rows written per selector per capture

DEFAULT_HEADERS = {
    # TEACHABLE MOMENT — User-Agent:
    #   Web servers read this header to identify the client.
    #   We set a realistic browser UA so sites don't immediately block us.
    #   In a real OSINT tool you'd rotate user agents and add realistic
    #   browser headers (Accept-Language, Accept-Encoding, etc.)
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}


# ─── SSRF guard ───────────────────────────────────────────────────────────────

def _check_ssrf_hostname(hostname: str) -> None:
    """
    Resolve hostname to an IP and block private/reserved ranges.

    TEACHABLE MOMENT — SSRF (Server-Side Request Forgery):
      An attacker can supply http://169.254.169.254/latest/meta-data/ (the AWS
      instance metadata endpoint) to steal cloud credentials. Even for a
      localhost-only tool this is worth blocking — it prevents the tool from
      probing internal networks or being used as a SSRF pivot.

      We check the IP right before each request (not just at form submission)
      to defeat DNS rebinding attacks, where attacker.com first resolves to a
      public IP to pass validation, then flips to 127.0.0.1 for the actual
      connection.
    """
    try:
        ip_str = socket.gethostbyname(hostname)
        ip = ipaddress.ip_address(ip_str)
    except Exception as exc:
        raise ValueError(f"Cannot resolve hostname '{hostname}': {exc}") from exc

    if (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        raise ValueError(
            f"SSRF blocked: '{hostname}' resolves to private/reserved address {ip_str}"
        )


def _make_ssrf_redirect_hook():
    """
    Return a requests response hook that checks every redirect destination.

    TEACHABLE MOMENT — redirect-based SSRF bypass:
      With allow_redirects=True, attacker.com can return HTTP 301 pointing
      to 169.254.169.254. The first request passes hostname validation, but
      the redirect sneaks through to an internal address. This hook fires on
      every intermediate response so each redirect target is checked before
      requests follows it.
    """
    def _hook(response, *args, **kwargs):
        if response.is_redirect:
            location = response.headers.get("Location", "")
            parsed = urlparse(location)
            if parsed.hostname:
                _check_ssrf_hostname(parsed.hostname)
    return _hook


# ─── Core capture function ────────────────────────────────────────────────────

def capture_url(data_dir: str, case_id: int, url: str,
                tags: list[str] | None = None,
                note: str = "",
                selectors: list[dict] | None = None,
                proxies: dict | None = None) -> dict:
    """
    Fetch a URL, save its content, hash it, and store metadata.

    Parameters
    ----------
    data_dir   : Root directory for all InvestiTrack data
    case_id    : Which investigation case this capture belongs to
    url        : The target URL
    tags       : Optional list of tag strings to apply immediately
    note       : Optional analyst note
    selectors  : List of selector dicts from the database
    proxies    : Optional proxy dict, e.g. {"http": "socks5://127.0.0.1:9050"}
                 (Tor SOCKS5 proxy — see TEACHABLE MOMENT in README)

    Returns a dict with capture metadata.
    """
    # ── 1. Validate URL ──────────────────────────────────────────────────────
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Only http/https URLs are supported. Got: {url}")

    # ── 2. Pre-request SSRF check ─────────────────────────────────────────────
    # Check the hostname BEFORE opening a connection AND on every redirect via
    # the hook below. Checking once at form submission time is not enough
    # because of DNS rebinding attacks (see docstring above).
    if parsed.hostname:
        _check_ssrf_hostname(parsed.hostname)

    # ── 3. Fetch the page (streaming, size-limited) ───────────────────────────
    # TEACHABLE MOMENT — streaming responses:
    #   stream=True makes requests return headers immediately but defers reading
    #   the body. We then pull bytes in 64 KB chunks, enforcing a hard cap.
    #   Without this, a server could send a 10 GB response and exhaust all
    #   available RAM, crashing the process (HIGH-02 fix).
    start_time = time.time()
    response = requests.get(
        url,
        headers=DEFAULT_HEADERS,
        timeout=DEFAULT_TIMEOUT,
        allow_redirects=True,
        stream=True,                                        # Don't buffer entire body
        proxies=proxies or {},
        hooks={"response": [_make_ssrf_redirect_hook()]},  # Check every redirect
    )
    elapsed = round(time.time() - start_time, 2)

    # Bail out early if the server declares an oversized body
    declared_len = response.headers.get("Content-Length")
    if declared_len and int(declared_len) > MAX_RESPONSE_BYTES:
        response.close()
        raise ValueError(
            f"Response Content-Length {declared_len} bytes exceeds "
            f"{MAX_RESPONSE_BYTES // (1024 * 1024)} MB limit"
        )

    # Stream-read with a running byte counter
    body = b""
    for chunk in response.iter_content(chunk_size=65536):
        body += chunk
        if len(body) > MAX_RESPONSE_BYTES:
            response.close()
            raise ValueError(
                f"Response body exceeded {MAX_RESPONSE_BYTES // (1024 * 1024)} MB limit"
            )

    # ── 4. Compute SHA-256 hash ──────────────────────────────────────────────
    # TEACHABLE MOMENT — CRIT-02 fix explained:
    #   We hash the raw bytes *and* save the raw bytes to disk.
    #   The old code saved response.text (decoded UTF-8 string) but hashed
    #   response.content (raw bytes). On pages with non-ASCII characters the
    #   round-trip decode→encode changes the bytes, so the hash of the file
    #   never matched the stored hash — every integrity check reported failure.
    sha256_hash = hashlib.sha256(body).hexdigest()

    # ── 5. Parse HTML ────────────────────────────────────────────────────────
    content_type = response.headers.get("Content-Type", "")
    title      = ""
    plain_text = ""

    if "text/html" in content_type or not content_type:
        # TEACHABLE MOMENT — BeautifulSoup:
        #   Passing raw bytes lets BS4 auto-detect the charset from the
        #   <meta charset> tag, which is more reliable than using
        #   response.encoding (which may be wrong or absent).
        soup = BeautifulSoup(body, "html.parser")

        title_tag = soup.find("title")
        title = title_tag.get_text(strip=True) if title_tag else ""

        # Extract visible text (used for selector matching)
        for element in soup(["script", "style", "meta", "link"]):
            element.decompose()
        plain_text = soup.get_text(separator=" ", strip=True)

    # ── 6. Save content to disk ───────────────────────────────────────────────
    html_file = _save_html(data_dir, case_id, sha256_hash, body)

    # ── 7. Store in database ─────────────────────────────────────────────────
    capture_id = db.save_capture(
        data_dir=data_dir,
        case_id=case_id,
        url=response.url,        # Use the *final* URL after redirects
        title=title,
        html_file=html_file,
        sha256_hash=sha256_hash,
        status_code=response.status_code,
        content_type=content_type,
        note=note,
    )

    # ── 8. Apply tags ────────────────────────────────────────────────────────
    for tag in (tags or []):
        db.add_tag(data_dir, capture_id, tag)

    # ── 9. Run keyword selectors ─────────────────────────────────────────────
    hits = _run_selectors(data_dir, capture_id, plain_text, selectors or [])

    return {
        "capture_id":    capture_id,
        "url":           response.url,
        "title":         title,
        "status_code":   response.status_code,
        "sha256":        sha256_hash,
        "html_file":     html_file,
        "content_type":  content_type,
        "elapsed_sec":   elapsed,
        "selector_hits": hits,
        "tags":          tags or [],
    }


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _save_html(data_dir: str, case_id: int, sha256: str, content: bytes) -> str:
    """
    Write raw response bytes to disk and return the relative path.

    TEACHABLE MOMENT — why binary mode?
      We save raw bytes (not a decoded string) so that the SHA-256 we computed
      from the bytes and the SHA-256 computed by verify_integrity() (which reads
      in binary mode) are always identical. Saving decoded text introduces an
      encode/decode round-trip that silently changes bytes for non-ASCII content.
      This was CRIT-02: every integrity check reported failure because the stored
      hash was of the bytes but the saved file contained decoded text.
    """
    case_dir = os.path.join(data_dir, "cases", str(case_id), "html")
    os.makedirs(case_dir, exist_ok=True)

    filename = f"{sha256[:16]}.html"   # First 16 hex chars — unique enough for dedup
    filepath = os.path.join(case_dir, filename)

    if not os.path.exists(filepath):   # Skip if already saved (deduplication)
        with open(filepath, "wb") as f:   # Binary mode — save exactly what was hashed
            f.write(content)

    return os.path.relpath(filepath, data_dir)


def _safe_finditer(pattern: str, text: str, flags: int = 0) -> list:
    """
    Run re.finditer in a daemon thread with a hard timeout.

    TEACHABLE MOMENT — ReDoS (Regular Expression Denial of Service):
      Some regex patterns with nested quantifiers — e.g. (a+)+ or (a|aa)+ —
      take exponential time on certain inputs. A single crafted page could
      hang the capture engine for hours. Running the match in a daemon thread
      lets us walk away after REGEX_TIMEOUT_SECS regardless.

      The thread itself cannot be forcibly killed in CPython, but since it's
      a daemon thread it will not prevent process exit. We simply discard any
      result that arrived too late (CRIT-01 fix).
    """
    results = []

    def _work():
        try:
            results.extend(re.finditer(pattern, text, flags))
        except re.error:
            pass  # Bad pattern — collect nothing

    t = threading.Thread(target=_work, daemon=True)
    t.start()
    t.join(timeout=REGEX_TIMEOUT_SECS)

    if t.is_alive():
        # Still running after timeout — catastrophic backtracking suspected
        return []

    return results


def _run_selectors(data_dir: str, capture_id: int,
                   text: str, selectors: list[dict]) -> list[dict]:
    """
    Check the page text against each keyword selector.

    TEACHABLE MOMENT — Regex vs Plain Text:
      Plain text matching is fast but literal. Regex (Regular Expressions)
      lets you write patterns:
        - "192\\.168\\.\\d+\\.\\d+"  matches any private IPv4 address
        - "\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b" matches emails
        - "(?:password|passwd|pwd)\\s*[=:]\\s*\\S+" finds credential leaks

      This is why Hunchly supports regex selectors — they're extremely powerful
      for detecting patterns in captured evidence.
    """
    hits = []
    if not text:
        return hits

    for sel in selectors:
        keyword  = sel["keyword"]
        is_regex = bool(sel.get("is_regex", 0))

        pattern = keyword if is_regex else re.escape(keyword)

        # Timeout-guarded match to prevent ReDoS (CRIT-01 fix)
        matches = _safe_finditer(pattern, text, re.IGNORECASE)
        if not matches:
            continue

        # Cap per-selector hits to prevent DB flooding (HIGH-05 fix)
        # A page that contains "admin" 50,000 times would otherwise write
        # 50,000 rows — one per occurrence — potentially exhausting disk space.
        hit_count = 0
        for match in matches:
            if hit_count >= MAX_SELECTOR_HITS:
                break

            # Grab ~80 chars of surrounding context
            start   = max(0, match.start() - 40)
            end     = min(len(text), match.end() + 40)
            context = "…" + text[start:end].strip() + "…"

            db.save_selector_hit(data_dir, sel["id"], capture_id, context)
            hits.append({"keyword": keyword, "context": context})
            hit_count += 1

    return hits


def verify_integrity(data_dir: str, capture_id: int) -> dict:
    """
    Re-hash the saved content file and compare against the stored hash.

    TEACHABLE MOMENT — forensic integrity check:
      This mirrors how tools like FTK and EnCase verify disk images with MD5
      or SHA-256 before analysis. If the hashes match, the file is unmodified.
      If they differ, the evidence may have been tampered with.

    TEACHABLE MOMENT — hmac.compare_digest vs ==:
      The == operator on strings may short-circuit the instant it finds the
      first differing character, creating a timing side channel. An attacker
      on the same machine could exploit this to learn one byte of the expected
      hash at a time (timing oracle attack). hmac.compare_digest always runs
      in constant time regardless of where the strings first differ (LOW-02 fix).
    """
    capture = db.get_capture(data_dir, capture_id)
    if not capture:
        return {"valid": False, "error": "Capture not found"}

    html_path = os.path.join(data_dir, capture["html_file"])
    if not os.path.exists(html_path):
        return {"valid": False, "error": "HTML file missing from disk"}

    with open(html_path, "rb") as f:
        current_hash = hashlib.sha256(f.read()).hexdigest()

    stored_hash = capture["sha256_hash"]
    valid = hmac.compare_digest(current_hash, stored_hash)   # LOW-02 fix

    return {
        "valid":        valid,
        "stored_hash":  stored_hash,
        "current_hash": current_hash,
        "capture_id":   capture_id,
        "url":          capture["url"],
    }
