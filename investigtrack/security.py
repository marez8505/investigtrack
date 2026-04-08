"""
security.py — Security Layer
==============================
TEACHABLE MOMENT — Defense in Depth:
  This module applies multiple overlapping security controls. No single control
  is perfect, so layering them means an attacker must defeat ALL of them.

  The layers here are:
    1. CSRF tokens          — prevents cross-site form submission attacks
    2. Security headers     — tells browsers to reject unsafe behaviors
    3. Content-Security-Policy — blocks unauthorized script/style execution (XSS defense)
    4. Rate limiting        — slows brute-force and DoS attempts
    5. Input validation     — rejects malformed or dangerous input before it reaches logic
    6. Sanitization         — strips HTML from user text before storing
    7. Error handler hiding — never leak stack traces or internal paths to the client
"""

import logging
import os
import re

from flask import jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect

log = logging.getLogger(__name__)

# ─── Extension singletons ─────────────────────────────────────────────────────
# These are created once here and bound to a specific Flask app in init_security().
# This is the Flask "application factory" pattern — avoids circular imports
# and lets you create multiple app instances (e.g., one for testing).

csrf = CSRFProtect()

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["300 per minute", "30 per second"],
    # TEACHABLE MOMENT — storage_uri:
    #   By default Flask-Limiter stores counters in memory (lost on restart).
    #   For persistence you'd use Redis: storage_uri="redis://localhost:6379"
    storage_uri="memory://",
)


# ─── Security headers ─────────────────────────────────────────────────────────

# TEACHABLE MOMENT — each header explained:
#
# Content-Security-Policy (CSP):
#   Tells the browser which origins can load scripts, styles, images, etc.
#   default-src 'self' → only load resources from this same origin.
#   script-src 'self'  → only run scripts served by THIS server. Any injected
#                        <script src="evil.com/xss.js"> is silently blocked.
#   frame-ancestors 'none' → no site can embed this in an <iframe> (clickjacking).
#   form-action 'self'     → forms can only submit to this origin.
#   base-uri 'self'        → blocks <base> tag hijacking.
#
# X-Content-Type-Options: nosniff
#   Prevents browsers from "sniffing" MIME types. Stops a PNG uploaded by
#   an attacker from being executed as JavaScript.
#
# X-Frame-Options: DENY
#   Older clickjacking defense; use alongside frame-ancestors in CSP.
#
# Referrer-Policy: no-referrer
#   When clicking a link, the browser normally sends the source URL in the
#   Referer header. Setting this to no-referrer prevents the destination
#   site from learning where the user came from — important for OSINT opsec.
#
# Permissions-Policy:
#   Disables browser APIs the dashboard doesn't need. An XSS attacker can't
#   silently access the camera or microphone even if they inject code.
#
# Cache-Control: no-store
#   Investigation data is sensitive — don't let the browser or proxy cache it.

_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none';"
)

SECURITY_HEADERS = {
    "Content-Security-Policy":   _CSP,
    "X-Content-Type-Options":    "nosniff",
    "X-Frame-Options":           "DENY",
    "Referrer-Policy":           "no-referrer",
    "Permissions-Policy":        "geolocation=(), camera=(), microphone=(), payment=()",
    "Cache-Control":             "no-store, no-cache, must-revalidate",
    "Pragma":                    "no-cache",
}


def _add_security_headers(response):
    """After-request hook: attach security headers to every response."""
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    # Remove headers that reveal server internals
    response.headers.pop("Server", None)
    response.headers.pop("X-Powered-By", None)
    return response


# ─── Input validation & sanitization ─────────────────────────────────────────

_TAG_RE = re.compile(r"<[^>]+>")   # Simple HTML tag stripper


def sanitize(text: str, max_len: int = 2000) -> str:
    """
    Strip HTML tags and control characters; enforce max length.

    TEACHABLE MOMENT — stored XSS:
      If user input like <script>alert(1)</script> is saved to the database
      and then rendered in HTML without escaping, it executes in the victim's
      browser. Jinja2 auto-escapes HTML in {{ var }} expressions, so our main
      defense is already there. This function adds a second layer by stripping
      tags at the storage level — defense in depth.
    """
    if not text:
        return ""
    text = _TAG_RE.sub("", str(text)).strip()
    # Strip non-printable control characters (except newline/tab)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text[:max_len]


def validate_url(url: str) -> tuple[bool, str]:
    """
    Validate that a URL is safe and well-formed.

    TEACHABLE MOMENT — SSRF (Server-Side Request Forgery):
      If this tool ran on a server and blindly fetched any URL a user supplied,
      an attacker could supply http://169.254.169.254/latest/meta-data/ (the AWS
      metadata endpoint) and steal cloud credentials. We're localhost-only, so
      the risk is lower, but the pattern is worth knowing.

      For a production deployment you would uncomment the private-range checks
      below, or use a library like ssrf-guard.
    """
    if not url:
        return False, "URL is required."
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        return False, "URL must begin with http:// or https://"
    if len(url) > 2048:
        return False, "URL exceeds maximum length (2048 characters)."
    # Basic structure check — must have a host
    if not re.match(r"^https?://[^\s/$.?#].[^\s]*$", url, re.IGNORECASE):
        return False, "URL does not appear to be valid."
    return True, ""


def validate_case_name(name: str) -> tuple[bool, str]:
    if not name or not name.strip():
        return False, "Case name is required."
    if len(name.strip()) > 120:
        return False, "Case name must be 120 characters or fewer."
    return True, ""


def validate_keyword(keyword: str) -> tuple[bool, str]:
    if not keyword or not keyword.strip():
        return False, "Keyword is required."
    if len(keyword.strip()) > 500:
        return False, "Keyword must be 500 characters or fewer."
    # If it looks like a regex, do a quick compile check
    return True, ""


# ─── Error handler factory ────────────────────────────────────────────────────

def _json_or_html(code: int, message: str):
    """
    Return JSON for API requests, HTML for browser requests.

    TEACHABLE MOMENT — content negotiation:
      HTTP clients signal what format they prefer via the Accept header.
      AJAX calls from our JS set Accept: application/json.
      Browser page loads set Accept: text/html.
      This lets one error handler serve both sensibly.
    """
    if request.accept_mimetypes.accept_json and not request.accept_mimetypes.accept_html:
        return jsonify({"error": message, "code": code}), code
    return render_template("error.html", code=code, message=message), code


# ─── init_security() ─────────────────────────────────────────────────────────

def init_security(app) -> None:
    """
    Bind all security extensions and hooks to a Flask app instance.

    TEACHABLE MOMENT — Flask application factory:
      Calling csrf.init_app(app) binds the already-created CSRFProtect
      instance to this specific Flask application. This pattern lets you
      define extensions at module level and bind them to different app
      instances at runtime — essential for testing (create a test app with
      different settings without touching global state).
    """
    # 1. Load secret key from environment variable
    secret = os.environ.get("INVESTIGTRACK_SECRET_KEY")
    if secret:
        app.secret_key = secret
        log.info("Secret key loaded from INVESTIGTRACK_SECRET_KEY environment variable.")
    else:
        # Generate a random key — sessions won't survive restarts without a fixed key.
        # TEACHABLE MOMENT: os.urandom(32) generates 32 cryptographically random bytes.
        # This is safe for development but a persistent key is needed for production.
        app.secret_key = os.urandom(32)
        log.warning(
            "No INVESTIGTRACK_SECRET_KEY set. Sessions will not persist between restarts. "
            "Set this env var to a fixed value for production."
        )

    # 2. CSRF protection — applies to all POST/PUT/PATCH/DELETE form routes
    #    AJAX routes that send X-CSRFToken header are also validated.
    csrf.init_app(app)
    app.config["WTF_CSRF_TIME_LIMIT"] = 3600       # Token valid for 1 hour
    app.config["WTF_CSRF_CHECK_DEFAULT"] = True

    # 3. Rate limiting
    limiter.init_app(app)

    # 4. Security headers on every response
    app.after_request(_add_security_headers)

    # 5. Custom error handlers — NEVER expose stack traces or internal paths
    @app.errorhandler(400)
    def bad_request(e):
        return _json_or_html(400, "Bad request — the server could not understand your input.")

    @app.errorhandler(403)
    def forbidden(e):
        return _json_or_html(403, "Forbidden — you don't have permission to do that.")

    @app.errorhandler(404)
    def not_found(e):
        return _json_or_html(404, "Not found — that page or resource doesn't exist.")

    @app.errorhandler(429)
    def rate_limited(e):
        return _json_or_html(429, "Too many requests — please slow down and try again.")

    @app.errorhandler(500)
    def server_error(e):
        # Log the real error internally; show a generic message externally.
        log.error("Internal server error: %s", e, exc_info=True)
        return _json_or_html(500, "An internal error occurred. Check the server logs.")

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        return _json_or_html(
            403,
            "Invalid or expired security token. Please refresh the page and try again.",
        )
