"""
Regression tests for URL-scheme allowlisting in rendered links.

Stored capture URLs are rendered inside <a href> attributes. Jinja2
autoescaping prevents HTML injection but not javascript:/data: URI execution,
so a non-http(s) value must not be emitted as an href.
"""

import os

from investigtrack import database as db
from investigtrack.dashboard import create_app
from investigtrack.report import generate_html_report
from investigtrack.urls import is_http_url

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES = os.path.join(ROOT, "templates")
STATIC = os.path.join(ROOT, "static")


def _seed(tmp_path, url):
    data_dir = str(tmp_path / "data")
    db.init_db(data_dir)
    case_id = db.create_case(data_dir, "Case")
    capture_id = db.save_capture(
        data_dir=data_dir,
        case_id=case_id,
        url=url,
        title="Example",
        html_file="cases/1/html/deadbeef.html",
        sha256_hash="a" * 64,
        status_code=200,
        content_type="text/html",
    )
    html_path = os.path.join(data_dir, "cases", "1", "html", "deadbeef.html")
    os.makedirs(os.path.dirname(html_path), exist_ok=True)
    with open(html_path, "wb") as f:
        f.write(b"<html><body>captured</body></html>")
    return data_dir, case_id, capture_id


def _app(data_dir):
    return create_app(data_dir, TEMPLATES, STATIC)


def test_is_http_url_accepts_http_and_https():
    for url in (
        "https://example.com",
        "http://example.com/path?q=1#frag",
        "https://example.com:8443/a",
    ):
        assert is_http_url(url) is True


def test_is_http_url_rejects_non_http_schemes_and_malformed_values():
    for url in (
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "java\nscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "//evil.example/x",
        "http://",
        "https://",
        "",
        None,
        123,
    ):
        assert is_http_url(url) is False


def test_detail_page_keeps_https_link(tmp_path):
    data_dir, case_id, capture_id = _seed(tmp_path, "https://example.com/path")
    client = _app(data_dir).test_client()
    response = client.get(f"/cases/{case_id}/captures/{capture_id}")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'href="https://example.com/path"' in body


def test_detail_page_disables_javascript_link(tmp_path):
    data_dir, case_id, capture_id = _seed(tmp_path, "javascript:alert('xss')")
    client = _app(data_dir).test_client()
    response = client.get(f"/cases/{case_id}/captures/{capture_id}")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'href="javascript:' not in body
    assert "javascript:alert" in body


def test_report_keeps_https_link(tmp_path):
    data_dir, case_id, _ = _seed(tmp_path, "https://example.com/path")
    output = str(tmp_path / "report.html")
    generate_html_report(data_dir, case_id, TEMPLATES, output)
    with open(output, encoding="utf-8") as f:
        html = f.read()
    assert 'href="https://example.com/path"' in html


def test_report_disables_javascript_link(tmp_path):
    data_dir, case_id, _ = _seed(tmp_path, "javascript:alert('xss')")
    output = str(tmp_path / "report.html")
    generate_html_report(data_dir, case_id, TEMPLATES, output)
    with open(output, encoding="utf-8") as f:
        html = f.read()
    assert 'href="javascript:' not in html
    assert "javascript:alert" in html


def test_detail_and_report_disable_data_link(tmp_path):
    data_dir, case_id, capture_id = _seed(tmp_path, "data:text/html,<script>alert(1)</script>")
    client = _app(data_dir).test_client()
    response = client.get(f"/cases/{case_id}/captures/{capture_id}")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'href="data:' not in body
    assert "data:text/html" in body

    output = str(tmp_path / "report.html")
    generate_html_report(data_dir, case_id, TEMPLATES, output)
    with open(output, encoding="utf-8") as f:
        html = f.read()
    assert 'href="data:' not in html
    assert "data:text/html" in html