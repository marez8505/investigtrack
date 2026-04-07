"""
dashboard.py — Flask Web Dashboard
=====================================
TEACHABLE MOMENT — Flask:
  Flask is a "micro web framework" — it gives you HTTP routing without
  imposing a specific project structure (unlike Django). It's perfect for
  building local admin dashboards and API servers.

  Key Flask concepts used here:
    - @app.route("/path")   — bind a URL path to a Python function
    - request.args          — query string parameters (?key=value)
    - request.form          — POST form data
    - jsonify()             — serialize a dict to a JSON response
    - render_template()     — render a Jinja2 HTML template
    - redirect(url_for())   — HTTP redirect to another route

  The dashboard runs on http://localhost:8080 — just like the real Hunchly!
  It's a local-only server (127.0.0.1), so it's not exposed to the network.
"""

import os

from flask import (Flask, jsonify, redirect, render_template,
                   request, send_from_directory, url_for, flash)

from . import database as db
from .capture import capture_url, verify_integrity
from .report import generate_html_report, generate_json_export

# ─── App factory ──────────────────────────────────────────────────────────────

def create_app(data_dir: str, template_dir: str, static_dir: str) -> Flask:
    """
    Flask application factory pattern.

    TEACHABLE MOMENT — factory pattern:
      Instead of creating `app = Flask(__name__)` globally, we wrap it in a
      function. This makes the app easier to test and configure — you can
      create multiple app instances with different settings.
    """
    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir,
    )
    # Secret key is required for Flask's session/flash feature
    # TEACHABLE MOMENT: In production, load this from an environment variable
    #   or a secrets manager — never hardcode it in source code!
    app.secret_key = os.urandom(24)

    # ── Index / case list ────────────────────────────────────────────────────
    @app.route("/")
    def index():
        cases = db.list_cases(data_dir)
        return render_template("index.html", cases=cases)

    # ── Create case ──────────────────────────────────────────────────────────
    @app.route("/cases/new", methods=["GET", "POST"])
    def new_case():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            desc = request.form.get("description", "").strip()
            if not name:
                flash("Case name is required.", "error")
                return render_template("new_case.html")
            try:
                case_id = db.create_case(data_dir, name, desc)
                flash(f'Case "{name}" created.', "success")
                return redirect(url_for("case_detail", case_id=case_id))
            except Exception as e:
                flash(str(e), "error")
        return render_template("new_case.html")

    # ── Case detail ──────────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>")
    def case_detail(case_id: int):
        case     = db.get_case(data_dir, case_id)
        if not case:
            flash("Case not found.", "error")
            return redirect(url_for("index"))
        captures  = db.get_captures(data_dir, case_id)
        selectors = db.get_selectors(data_dir, case_id)
        hits      = db.get_selector_hits(data_dir, case_id)

        for cap in captures:
            cap["tags"] = db.get_tags(data_dir, cap["id"])

        query = request.args.get("q", "").strip()
        if query:
            captures = db.search_captures(data_dir, case_id, query)
            for cap in captures:
                if "tags" not in cap:
                    cap["tags"] = db.get_tags(data_dir, cap["id"])

        return render_template(
            "case.html",
            case=case,
            captures=captures,
            selectors=selectors,
            hits=hits,
            search_query=query,
        )

    # ── Capture a URL (POST from dashboard) ──────────────────────────────────
    @app.route("/cases/<int:case_id>/capture", methods=["POST"])
    def do_capture(case_id: int):
        url   = request.form.get("url", "").strip()
        note  = request.form.get("note", "").strip()
        tags  = [t.strip() for t in request.form.get("tags", "").split(",") if t.strip()]
        proxy = request.form.get("proxy", "").strip()

        if not url:
            flash("URL is required.", "error")
            return redirect(url_for("case_detail", case_id=case_id))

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
            hits = len(result.get("selector_hits", []))
            msg  = f"Captured: {result['title'] or url} (SHA-256: {result['sha256'][:12]}…)"
            if hits:
                msg += f" — {hits} selector hit(s)!"
            flash(msg, "success")
        except Exception as e:
            flash(f"Capture failed: {e}", "error")

        return redirect(url_for("case_detail", case_id=case_id))

    # ── View captured HTML ───────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/captures/<int:capture_id>/view")
    def view_capture(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture:
            return "Not found", 404
        tags = db.get_tags(data_dir, capture_id)
        integrity = verify_integrity(data_dir, capture_id)
        return render_template(
            "capture_detail.html",
            capture=capture,
            tags=tags,
            integrity=integrity,
            case_id=case_id,
        )

    # ── Serve raw HTML file ──────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/captures/<int:capture_id>/raw")
    def raw_capture(case_id: int, capture_id: int):
        capture = db.get_capture(data_dir, capture_id)
        if not capture:
            return "Not found", 404
        html_abs = os.path.join(data_dir, capture["html_file"])
        directory = os.path.dirname(html_abs)
        filename  = os.path.basename(html_abs)
        return send_from_directory(directory, filename)

    # ── Update note ──────────────────────────────────────────────────────────
    @app.route("/captures/<int:capture_id>/note", methods=["POST"])
    def update_note(capture_id: int):
        note     = request.form.get("note", "")
        case_id  = request.form.get("case_id", type=int)
        db.update_capture_note(data_dir, capture_id, note)
        flash("Note updated.", "success")
        return redirect(url_for("view_capture", case_id=case_id, capture_id=capture_id))

    # ── Add tag ──────────────────────────────────────────────────────────────
    @app.route("/captures/<int:capture_id>/tags", methods=["POST"])
    def add_tag_route(capture_id: int):
        label   = request.form.get("label", "").strip()
        case_id = request.form.get("case_id", type=int)
        if label:
            db.add_tag(data_dir, capture_id, label)
        return redirect(url_for("view_capture", case_id=case_id, capture_id=capture_id))

    # ── Delete capture ───────────────────────────────────────────────────────
    @app.route("/captures/<int:capture_id>/delete", methods=["POST"])
    def delete_capture(capture_id: int):
        case_id = request.form.get("case_id", type=int)
        db.delete_capture(data_dir, capture_id)
        flash("Capture deleted.", "success")
        return redirect(url_for("case_detail", case_id=case_id))

    # ── Add selector ─────────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/selectors", methods=["POST"])
    def add_selector_route(case_id: int):
        keyword  = request.form.get("keyword", "").strip()
        is_regex = bool(request.form.get("is_regex"))
        if keyword:
            db.add_selector(data_dir, case_id, keyword, is_regex)
            flash(f'Selector "{keyword}" added.', "success")
        return redirect(url_for("case_detail", case_id=case_id))

    # ── Verify integrity (API endpoint) ──────────────────────────────────────
    @app.route("/api/captures/<int:capture_id>/verify")
    def api_verify(capture_id: int):
        """
        TEACHABLE MOMENT — REST API design:
          This endpoint returns JSON instead of HTML.
          REST (Representational State Transfer) APIs use HTTP methods:
            GET    → read data
            POST   → create data
            PUT    → replace data
            PATCH  → partial update
            DELETE → remove data
          The /api/ prefix signals "this returns data, not a web page."
        """
        result = verify_integrity(data_dir, capture_id)
        return jsonify(result)

    # ── Export HTML report ───────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/export/html")
    def export_html(case_id: int):
        case = db.get_case(data_dir, case_id)
        if not case:
            return "Not found", 404
        out_dir  = os.path.join(data_dir, "exports")
        os.makedirs(out_dir, exist_ok=True)
        filename = f"case_{case_id}_report.html"
        out_path = os.path.join(out_dir, filename)
        generate_html_report(data_dir, case_id, template_dir, out_path)
        return send_from_directory(out_dir, filename, as_attachment=True)

    # ── Export JSON ──────────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/export/json")
    def export_json(case_id: int):
        case = db.get_case(data_dir, case_id)
        if not case:
            return "Not found", 404
        out_dir  = os.path.join(data_dir, "exports")
        os.makedirs(out_dir, exist_ok=True)
        filename = f"case_{case_id}_export.json"
        out_path = os.path.join(out_dir, filename)
        generate_json_export(data_dir, case_id, out_path)
        return send_from_directory(out_dir, filename, as_attachment=True)

    # ── Delete case ──────────────────────────────────────────────────────────
    @app.route("/cases/<int:case_id>/delete", methods=["POST"])
    def delete_case_route(case_id: int):
        db.delete_case(data_dir, case_id)
        flash("Case deleted.", "success")
        return redirect(url_for("index"))

    return app
