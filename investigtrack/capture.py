"""
capture.py — Web Page Capture Engine
======================================
TEACHABLE MOMENT:
  This is the heart of the tool. When you visit a URL, we:
    1. Fetch the raw HTTP response (headers + body)
    2. Hash the raw content with SHA-256 → forensic fingerprint
    3. Parse the HTML to extract the page title
    4. Save the HTML to disk for offline review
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
import os
import re
import time
from datetime import datetime
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from . import database as db


# ─── Configuration ────────────────────────────────────────────────────────────

DEFAULT_TIMEOUT = 20  # seconds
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

    # ── 2. Fetch the page ────────────────────────────────────────────────────
    start_time = time.time()
    response = requests.get(
        url,
        headers=DEFAULT_HEADERS,
        timeout=DEFAULT_TIMEOUT,
        allow_redirects=True,   # Follow HTTP 301/302 redirects
        proxies=proxies or {},
    )
    elapsed = round(time.time() - start_time, 2)

    # ── 3. Compute SHA-256 hash ──────────────────────────────────────────────
    # TEACHABLE MOMENT — hashlib:
    #   hashlib.sha256() creates a SHA-256 hash object.
    #   We feed it the raw *bytes* of the response body (not the decoded text)
    #   so the hash covers exactly what the server sent — nothing more.
    sha256_hash = hashlib.sha256(response.content).hexdigest()

    # ── 4. Parse HTML ────────────────────────────────────────────────────────
    content_type = response.headers.get("Content-Type", "")
    title = ""
    plain_text = ""

    if "text/html" in content_type or not content_type:
        # TEACHABLE MOMENT — BeautifulSoup:
        #   BS4 parses HTML into a navigable tree. "html.parser" is Python's
        #   built-in parser; "lxml" is faster but requires a C extension.
        soup = BeautifulSoup(response.text, "html.parser")

        title_tag = soup.find("title")
        title = title_tag.get_text(strip=True) if title_tag else ""

        # Extract visible text (used for selector matching)
        # Remove script and style elements first
        for element in soup(["script", "style", "meta", "link"]):
            element.decompose()
        plain_text = soup.get_text(separator=" ", strip=True)

    # ── 5. Save HTML to disk ─────────────────────────────────────────────────
    html_file = _save_html(data_dir, case_id, sha256_hash, response.text)

    # ── 6. Store in database ─────────────────────────────────────────────────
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

    # ── 7. Apply tags ────────────────────────────────────────────────────────
    for tag in (tags or []):
        db.add_tag(data_dir, capture_id, tag)

    # ── 8. Run keyword selectors ─────────────────────────────────────────────
    hits = _run_selectors(data_dir, capture_id, plain_text, selectors or [])

    return {
        "capture_id": capture_id,
        "url": response.url,
        "title": title,
        "status_code": response.status_code,
        "sha256": sha256_hash,
        "html_file": html_file,
        "content_type": content_type,
        "elapsed_sec": elapsed,
        "selector_hits": hits,
        "tags": tags or [],
    }


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _save_html(data_dir: str, case_id: int, sha256: str, html: str) -> str:
    """
    Write HTML to disk and return the relative path.

    TEACHABLE MOMENT — file naming strategy:
      We use the SHA-256 hash as the filename. This means:
        - Two captures of the *same* page content map to the same file
          (deduplication — saves space on long investigations)
        - The filename itself is proof of integrity
    """
    case_dir = os.path.join(data_dir, "cases", str(case_id), "html")
    os.makedirs(case_dir, exist_ok=True)

    filename = f"{sha256[:16]}.html"   # Use first 16 chars — still unique enough
    filepath = os.path.join(case_dir, filename)

    if not os.path.exists(filepath):   # Skip if already saved (dedup)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)

    # Return a path relative to data_dir for portability
    return os.path.relpath(filepath, data_dir)


def _run_selectors(data_dir: str, capture_id: int,
                   text: str, selectors: list[dict]) -> list[dict]:
    """
    Check the page text against each keyword selector.

    TEACHABLE MOMENT — Regex vs Plain Text:
      Plain text matching is fast but literal. Regex (Regular Expressions)
      lets you write patterns:
        - "192\\.168\\.\\d+\\.\\d+"  matches any private IPv4 address
        - "\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b" matches email addresses
        - "(?:password|passwd|pwd)\\s*[=:]\\s*\\S+" finds credential leaks

      This is why Hunchly supports regex selectors — they're extremely powerful
      for detecting patterns like IP addresses, emails, or credential strings.
    """
    hits = []
    if not text:
        return hits

    for sel in selectors:
        keyword = sel["keyword"]
        is_regex = bool(sel.get("is_regex", 0))

        try:
            if is_regex:
                matches = list(re.finditer(keyword, text, re.IGNORECASE))
            else:
                # Escape special regex chars so plain-text search is literal
                pattern = re.escape(keyword)
                matches = list(re.finditer(pattern, text, re.IGNORECASE))
        except re.error:
            continue   # Bad regex — skip silently

        for match in matches:
            # Grab ~80 chars of surrounding context
            start = max(0, match.start() - 40)
            end   = min(len(text), match.end() + 40)
            context = "…" + text[start:end].strip() + "…"

            db.save_selector_hit(data_dir, sel["id"], capture_id, context)
            hits.append({"keyword": keyword, "context": context})

    return hits


def verify_integrity(data_dir: str, capture_id: int) -> dict:
    """
    Re-hash the saved HTML file and compare against the stored hash.

    TEACHABLE MOMENT — forensic integrity check:
      This is the same concept used in digital forensics to verify evidence
      hasn't been modified since collection. If the hashes match, the file
      is untouched. If they differ, something (or someone) changed it.

      This mirrors how tools like FTK and EnCase verify disk images using MD5
      or SHA-256 before analysis.
    """
    capture = db.get_capture(data_dir, capture_id)
    if not capture:
        return {"valid": False, "error": "Capture not found"}

    html_path = os.path.join(data_dir, capture["html_file"])
    if not os.path.exists(html_path):
        return {"valid": False, "error": "HTML file missing from disk"}

    with open(html_path, "rb") as f:
        current_hash = hashlib.sha256(f.read()).hexdigest()

    # TEACHABLE MOMENT — hmac.compare_digest vs ==:
    #   For security-sensitive comparisons, use hmac.compare_digest() to
    #   prevent timing attacks. Here we're just displaying a result to
    #   the user, so == is fine.
    stored_hash = capture["sha256_hash"]
    valid = current_hash == stored_hash

    return {
        "valid": valid,
        "stored_hash": stored_hash,
        "current_hash": current_hash,
        "capture_id": capture_id,
        "url": capture["url"],
    }
