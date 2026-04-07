"""
test_core.py — Unit Tests
===========================
TEACHABLE MOMENT — pytest:
  pytest is the standard Python testing framework. Tests are plain functions
  that start with 'test_'. pytest finds them automatically and runs them all.

  Why test? In OSINT/cybersecurity tools:
    - Wrong hashes = false evidence integrity → case thrown out
    - Missing captures = lost evidence
    - Broken search = analyst misses key findings
  Testing catches these regressions before they matter.

  Run tests with:
    pytest tests/ -v

  Key pytest concepts:
    - assert statements report exactly what went wrong
    - tmp_path fixture provides a temp directory (auto-cleaned)
    - monkeypatch lets you mock network calls so tests run offline
"""

import hashlib
import os

import pytest

from investigtrack import database as db
from investigtrack.capture import _save_html, verify_integrity


# ─── Database tests ───────────────────────────────────────────────────────────

def test_create_and_list_case(tmp_path):
    """Test basic case creation and retrieval."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)

    cid = db.create_case(data_dir, "Test Case", "A description")
    assert cid == 1

    cases = db.list_cases(data_dir)
    assert len(cases) == 1
    assert cases[0]["name"] == "Test Case"
    assert cases[0]["description"] == "A description"


def test_unique_case_names(tmp_path):
    """Duplicate case names should raise an error."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)

    db.create_case(data_dir, "Unique Name")
    with pytest.raises(Exception):
        db.create_case(data_dir, "Unique Name")


def test_save_and_retrieve_capture(tmp_path):
    """Test that a capture can be saved and retrieved."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid = db.create_case(data_dir, "Case A")

    cap_id = db.save_capture(
        data_dir=data_dir,
        case_id=cid,
        url="https://example.com",
        title="Example Domain",
        html_file="cases/1/html/abc123.html",
        sha256_hash="a" * 64,
        status_code=200,
        content_type="text/html",
        note="test note",
    )
    assert cap_id == 1

    cap = db.get_capture(data_dir, cap_id)
    assert cap["url"] == "https://example.com"
    assert cap["title"] == "Example Domain"
    assert cap["sha256_hash"] == "a" * 64
    assert cap["note"] == "test note"


def test_tags(tmp_path):
    """Tags should be addable and retrievable."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid    = db.create_case(data_dir, "Tag Test")
    cap_id = db.save_capture(data_dir, cid, "https://x.com", "", "", "b" * 64, 200, "")

    db.add_tag(data_dir, cap_id, "malware")
    db.add_tag(data_dir, cap_id, "c2")

    tags = db.get_tags(data_dir, cap_id)
    assert set(tags) == {"malware", "c2"}


def test_tag_deduplication(tmp_path):
    """Adding the same tag twice should not create a duplicate."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid    = db.create_case(data_dir, "Dedup Test")
    cap_id = db.save_capture(data_dir, cid, "https://y.com", "", "", "c" * 64, 200, "")

    db.add_tag(data_dir, cap_id, "phishing")
    db.add_tag(data_dir, cap_id, "phishing")

    tags = db.get_tags(data_dir, cap_id)
    assert tags.count("phishing") == 1


def test_selectors(tmp_path):
    """Selectors should be added and retrieved."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid = db.create_case(data_dir, "Selector Test")

    sid1 = db.add_selector(data_dir, cid, "admin", is_regex=False)
    sid2 = db.add_selector(data_dir, cid, r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", is_regex=True)

    sels = db.get_selectors(data_dir, cid)
    assert len(sels) == 2
    assert sels[0]["keyword"] == "admin"
    assert sels[1]["is_regex"] == 1


def test_search_captures(tmp_path):
    """Search should return captures matching the query."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid = db.create_case(data_dir, "Search Test")

    db.save_capture(data_dir, cid, "https://admin.example.com", "Admin Panel", "", "d"*64, 200, "")
    db.save_capture(data_dir, cid, "https://normal.example.com", "Normal Page", "", "e"*64, 200, "")

    results = db.search_captures(data_dir, cid, "admin")
    assert len(results) == 1
    assert results[0]["title"] == "Admin Panel"


def test_cascade_delete(tmp_path):
    """Deleting a case should cascade-delete its captures and tags."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid    = db.create_case(data_dir, "Cascade Test")
    cap_id = db.save_capture(data_dir, cid, "https://x.com", "", "", "f"*64, 200, "")
    db.add_tag(data_dir, cap_id, "important")

    db.delete_case(data_dir, cid)

    assert db.get_case(data_dir, cid) is None
    assert db.get_capture(data_dir, cap_id) is None


# ─── HTML save / integrity tests ──────────────────────────────────────────────

def test_save_html_dedup(tmp_path):
    """Saving the same HTML twice should produce the same file path."""
    data_dir  = str(tmp_path)
    html      = "<html><body>Hello</body></html>"
    sha256    = hashlib.sha256(html.encode()).hexdigest()

    path1 = _save_html(data_dir, 1, sha256, html)
    path2 = _save_html(data_dir, 1, sha256, html)
    assert path1 == path2


def test_integrity_ok(tmp_path):
    """verify_integrity should return valid=True for an unmodified file."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid  = db.create_case(data_dir, "Integrity Test")

    html    = "<html><body>Evidence</body></html>"
    sha256  = hashlib.sha256(html.encode()).hexdigest()
    html_file = _save_html(data_dir, cid, sha256, html)

    cap_id = db.save_capture(data_dir, cid, "https://evidence.com", "",
                              html_file, sha256, 200, "text/html")

    result = verify_integrity(data_dir, cap_id)
    assert result["valid"] is True
    assert result["stored_hash"] == result["current_hash"]


def test_integrity_tampered(tmp_path):
    """verify_integrity should return valid=False if file is modified."""
    data_dir = str(tmp_path)
    db.init_db(data_dir)
    cid  = db.create_case(data_dir, "Tamper Test")

    html    = "<html><body>Original</body></html>"
    sha256  = hashlib.sha256(html.encode()).hexdigest()
    html_file = _save_html(data_dir, cid, sha256, html)

    cap_id = db.save_capture(data_dir, cid, "https://tamper.com", "",
                              html_file, sha256, 200, "text/html")

    # Tamper with the file
    full_path = os.path.join(data_dir, html_file)
    with open(full_path, "w") as f:
        f.write("<html><body>TAMPERED</body></html>")

    result = verify_integrity(data_dir, cap_id)
    assert result["valid"] is False
    assert result["stored_hash"] != result["current_hash"]
