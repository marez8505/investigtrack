"""
dashboard.py — Secure Flask Web Dashboard (v2)
================================================
TEACHABLE MOMENT — what changed from v1:
  v1 was a basic Flask app with no security controls.
  v2 adds:
    - CSRF tokens on every state-changing route
    - Input validation before any DB write
    - JSON API endpoints for AJAX (no full-page reloads)
    - Context processor to inject sidebar data into every template
    - Custom error handlers that never leak internals
    - Rate limiting on capture endpoints (prevent abuse)
    - X-CSRFToken header support for AJAX requests
    - Proper HTTP methods (DELETE, PATCH via method override)
"""

import os

from flask import (Flask, abort, flash, jsonify, redirect,
                   render_template, request, send_from_directory, url_for)

from . import database as db
from .capture import capture_url, verify_integrity
from .report import generate_html_report, generate_json_export
from .security import (csrf, init_security, limiter,
                       sanitize, validate_case_name,
                       validate_keyword, validate_url)
from .urls import is_http_url


# ─── App factory ──────────────────────────────────────────────────────────────

def create_app(data_dir: str, template_dir: str, static_dir: str) -> Flask:
    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir,
    )

    # ── Session configuration ─────────────────────────────────────────────────
    # TEACHABLE MOMENT — Flask session cookies:
    #   Flask sessions are signed (not encrypted) with the secret key.
    #   These settings make the cookie much harder to steal or misuse.
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,   # JS cannot read the cookie (blocks XSS theft)
        SESSION_COOKIE_SAMESITE="Lax",  # Blocks CSRF from cross-origin requests
        SESSION_COOKIE_SECURE=False,    # Set True if running behind HTTPS
        SESSION_COOKIE_NAME="it_session",
        PREFERRED_URL_SCHEME="http",
    )

    # ── Bind security extensions ──────────────────────────────────────────────
    init_security(app)

    # Jinja2 autoescaping prevents HTML injection but not URL-scheme XSS.
    # Templates call is_http_url before emitting an href.
    app.jinja_env.filters["is_http_url"] = is_http_url

    # ── Context processor — inject sidebar data into all templates ────────────
    # TEACHABLE MOMENT — context_processor:
    #   This function runs before EVERY template render. Anything it returns
    #   is available in every template without explicit passing.
    #   We use it to populate the sidebar's case list globally.
    @app.context_processor
    def inject_globals():
        # MED-05 fix: skip the DB query for JSON API routes. Every API request
        # triggered inject_globals(), which ran a SELECT even for DELETE calls
        # where template context is never used.
        if request.path.startswith("/api/"):
            return {"all_cases": [], "current_case_id": None}
        return {
            "all_cases": db.list_cases(data_dir),
            "current_case_id": None,   # overridden per-route where needed
        }

    # ── CSRF: also accept token from X-CSRFToken header (for AJAX) ───────────
    # TEACHABLE MOMENT — CSRF in AJAX:
    #   Forms POST the csrf_token in the request body.
    #   AJAX fetch() calls send it in a custom header instead.
    #   Flask-WTF checks both automatically when configured this way.
    app.config["WTF_CSRF_HEADERS"] = ["X-CSRFToken"]

    # ═══════════════════════════════════════════════════════════════════════════
    # PAGE ROUTES
    # ═══════════════════════════════════════════════════════════════════════════

    @app.route("/")
    def index():
        cases = db.list_cases(data_dir)
        # Aggregate stats for dashboard cards
        total_captures = sum(c["capture_count"] for c in cases)
        return render_template(
            "index.html",
            cases=cases,
            total_captures=total_captures,
        )

    # ── New case ──────────────────────────────────────────────────────────────
    @app.route("/cases/new", methods=["GET", "POST"])
    def new_case():
        if request.method == "POST":
            name = sanitize(request.form.get("name", ""), max_len=120)
            desc = sanitize(request.form.get("description", ""), max_len=1000)

            ok, err = validate_case_name(name)
            if not ok:
                flash(err, "error")
                return render_template("new_case.html"), 400

            try:
                case_id = db.create_case(data_dir, name, desc)
                flash(f'Case "{name}" created.', "success")
                return redirect(url_for("case_detail", case_id=case_id))
            except Exception:
                flash("A case with that name already exists.", "error")
                return render_template("new_case.html"), 409

        return render_template("new_case.html")

    # ── Case detail ───────────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>")
    def case_detail(case_id: int):
        case = db.get_case(data_dir, case_id)
        if not case:
            abort(404)

        query     = sanitize(request.args.get("q", ""), max_len=200)
        captures  = (db.search_captures(data_dir, case_id, query)
                     if query else db.get_captures(data_dir, case_id))
        selectors = db.get_selectors(data_dir, case_id)
        hits      = db.get_selector_hits(data_dir, case_id)

        for cap in captures:
            cap["tags"] = db.get_tags(data_dir, cap["id"])

        return render_template(
            "case.html",
            case=case,
            captures=captures,
            selectors=selectors,
            hits=hits,
            search_query=query,
            current_case_id=case_id,
        )

    # ── Capture detail page ───────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/captures/<int:capture_id>")
    def view_capture(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            abort(404)
        tags      = db.get_tags(data_dir, capture_id)
        integrity = verify_integrity(data_dir, capture_id)
        return render_template(
            "capture_detail.html",
            capture=capture,
            tags=tags,
            integrity=integrity,
            case_id=case_id,
            current_case_id=case_id,
        )

    # ── Serve raw captured HTML ───────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/captures/<int:capture_id>/raw")
    def raw_capture(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            abort(404)
        html_abs  = os.path.join(data_dir, capture["html_file"])
        directory = os.path.dirname(html_abs)
        filename  = os.path.basename(html_abs)
        resp = send_from_directory(directory, filename)
        # HIGH-04 fix: sandbox the captured page so XSS payloads in the captured
        # HTML cannot access InvestiTrack cookies or make authenticated requests.
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        resp.headers["X-Content-Type-Options"]  = "nosniff"
        return resp

    # ── Export HTML report ────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/export/html")
    def export_html(case_id: int):
        if not db.get_case(data_dir, case_id):
            abort(404)
        out_dir  = os.path.join(data_dir, "exports")
        os.makedirs(out_dir, exist_ok=True)
        filename = f"case_{case_id}_report.html"
        generate_html_report(data_dir, case_id, template_dir,
                             os.path.join(out_dir, filename))
        return send_from_directory(out_dir, filename, as_attachment=True)

    # ── Export JSON ───────────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/export/json")
    def export_json(case_id: int):
        if not db.get_case(data_dir, case_id):
            abort(404)
        out_dir  = os.path.join(data_dir, "exports")
        os.makedirs(out_dir, exist_ok=True)
        filename = f"case_{case_id}_export.json"
        generate_json_export(data_dir, case_id, os.path.join(out_dir, filename))
        return send_from_directory(out_dir, filename, as_attachment=True)

    # ═══════════════════════════════════════════════════════════════════════════
    # JSON API  — all return application/json, all protected by CSRF
    # ═══════════════════════════════════════════════════════════════════════════

    @app.route("/api/cases/<int:case_id>/capture", methods=["POST"])
    @limiter.limit("20 per minute")   # Prevent rapid-fire capture abuse
    def api_capture(case_id: int):
        """
        AJAX capture endpoint.

        TEACHABLE MOMENT — why rate-limit captures?
          An attacker (or runaway script) could flood this endpoint and
          hammer external servers, which could:
            a) Get your IP blocked by those servers
            b) Overload your local disk with captured HTML
            c) Be used as a DDoS amplifier
          Rate limiting to 20 captures/minute is a reasonable ceiling.
        """
        case = db.get_case(data_dir, case_id)
        if not case:
            return jsonify({"error": "Case not found."}), 404

        data  = request.get_json(silent=True) or {}
        url   = sanitize(data.get("url", ""), max_len=2048)
        note  = sanitize(data.get("note", ""), max_len=2000)
        tags  = [sanitize(t, 60) for t in data.get("tags", []) if t]
        proxy = sanitize(data.get("proxy", ""), max_len=200)

        ok, err = validate_url(url)
        if not ok:
            return jsonify({"error": err}), 400

        selectors = db.get_selectors(data_dir, case_id)
        proxies   = {"http": proxy, "https": proxy} if proxy else None

        try:
            result = capture_url(
                data_dir=data_dir,
                case_id=case_id,
                url=url,
                tags=tags,
                note=note,
                selectors=selectors,
                proxies=proxies,
            )
            result["tags"] = tags
            return jsonify({"success": True, "capture": result}), 201
        except Exception as e:
            # TEACHABLE MOMENT — never return str(e) to the client in production.
            # It may contain internal paths, library names, or stack details.
            app.logger.error("Capture failed for %s: %s", url, e, exc_info=True)
            return jsonify({"error": "Capture failed. Check server logs."}), 502

    # HIGH-03 fix: all capture mutation routes now require the owning case_id
    # in the URL. The handler verifies capture["case_id"] == case_id before
    # acting. Without this, any session could delete/modify captures from other
    # cases by guessing IDs (Insecure Direct Object Reference / IDOR).

    @app.route("/api/cases/<int:case_id>/captures/<int:capture_id>", methods=["DELETE"])
    def api_delete_capture(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            return jsonify({"error": "Not found."}), 404
        db.delete_capture(data_dir, capture_id)
        return jsonify({"success": True}), 200

    @app.route("/api/cases/<int:case_id>/captures/<int:capture_id>/note", methods=["PATCH"])
    def api_update_note(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            return jsonify({"error": "Not found."}), 404
        data = request.get_json(silent=True) or {}
        note = sanitize(data.get("note", ""), max_len=2000)
        db.update_capture_note(data_dir, capture_id, note)
        return jsonify({"success": True}), 200

    @app.route("/api/cases/<int:case_id>/captures/<int:capture_id>/tags", methods=["POST"])
    def api_add_tag(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            return jsonify({"error": "Not found."}), 404
        data  = request.get_json(silent=True) or {}
        label = sanitize(data.get("label", ""), max_len=60)
        if not label:
            return jsonify({"error": "Tag label is required."}), 400
        db.add_tag(data_dir, capture_id, label)
        return jsonify({"success": True, "label": label}), 201

    @app.route("/api/cases/<int:case_id>/captures/<int:capture_id>/tags/<label>", methods=["DELETE"])
    def api_remove_tag(case_id: int, capture_id: int, label: str):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            return jsonify({"error": "Not found."}), 404
        db.remove_tag(data_dir, capture_id, sanitize(label, 60))
        return jsonify({"success": True}), 200

    @app.route("/api/cases/<int:case_id>/captures/<int:capture_id>/verify")
    def api_verify(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture or capture["case_id"] != case_id:
            return jsonify({"error": "Not found."}), 404
        result = verify_integrity(data_dir, capture_id)
        return jsonify(result)

    @app.route("/api/cases/<int:case_id>/selectors", methods=["POST"])
    def api_add_selector(case_id: int):
        if not db.get_case(data_dir, case_id):
            return jsonify({"error": "Case not found."}), 404
        data     = request.get_json(silent=True) or {}
        keyword  = sanitize(data.get("keyword", ""), max_len=500)
        is_regex = bool(data.get("is_regex", False))

        ok, err = validate_keyword(keyword)
        if not ok:
            return jsonify({"error": err}), 400

        sid = db.add_selector(data_dir, case_id, keyword, is_regex)
        return jsonify({"success": True, "id": sid, "keyword": keyword, "is_regex": is_regex}), 201

    @app.route("/api/cases/<int:case_id>", methods=["DELETE"])
    def api_delete_case(case_id: int):
        if not db.get_case(data_dir, case_id):
            return jsonify({"error": "Not found."}), 404
        db.delete_case(data_dir, case_id)
        return jsonify({"success": True}), 200

    @app.route("/api/cases/<int:case_id>/stats")
    def api_case_stats(case_id: int):
        case = db.get_case(data_dir, case_id)
        if not case:
            return jsonify({"error": "Not found."}), 404
        captures = db.get_captures(data_dir, case_id)
        hits     = db.get_selector_hits(data_dir, case_id)
        return jsonify({
            "capture_count":  len(captures),
            "selector_hits":  len(hits),
            "selector_count": len(db.get_selectors(data_dir, case_id)),
        })

    return app
