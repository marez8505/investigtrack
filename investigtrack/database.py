"""
database.py — SQLite Database Layer
====================================
TEACHABLE MOMENT:
  SQLite is a lightweight, file-based relational database that requires no server.
  It's perfect for local forensic tools because:
    - All data lives in a single .db file (easy to archive/transfer)
    - It supports SQL queries for powerful searching
    - Python ships with sqlite3 in its standard library (no extra install)

  In a production forensic tool you'd add encryption (SQLCipher) to protect
  sensitive investigation data.
"""

import sqlite3
import os
from datetime import datetime, timezone


def _utcnow() -> str:
    """Return current UTC time as ISO string (timezone-aware)."""
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', '')


# ─── Path helpers ─────────────────────────────────────────────────────────────

def get_db_path(data_dir: str) -> str:
    """Return the absolute path to the SQLite database file."""
    return os.path.join(data_dir, "investigtrack.db")


# ─── Schema ───────────────────────────────────────────────────────────────────

SCHEMA = """
-- TEACHABLE MOMENT: Each CREATE TABLE IF NOT EXISTS is idempotent —
-- running it multiple times won't duplicate the table or lose data.

CREATE TABLE IF NOT EXISTS cases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT,
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS captures (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL,
    url          TEXT    NOT NULL,
    title        TEXT,
    html_file    TEXT,              -- relative path to saved content
    screenshot   TEXT,              -- relative path to screenshot (optional)
    sha256_hash  TEXT    NOT NULL,  -- forensic integrity hash
    status_code  INTEGER,
    content_type TEXT,
    note         TEXT,
    captured_at  TEXT    NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tags (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id INTEGER NOT NULL,
    label      TEXT    NOT NULL,
    UNIQUE (capture_id, label),
    FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS selectors (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id   INTEGER NOT NULL,
    keyword   TEXT    NOT NULL,
    is_regex  INTEGER NOT NULL DEFAULT 0,   -- 0=plain text, 1=regex
    created_at TEXT   NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS selector_hits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    selector_id INTEGER NOT NULL,
    capture_id  INTEGER NOT NULL,
    context     TEXT,   -- snippet of text where keyword was found
    FOREIGN KEY (selector_id) REFERENCES selectors(id) ON DELETE CASCADE,
    FOREIGN KEY (capture_id)  REFERENCES captures(id)  ON DELETE CASCADE
);

-- Index speeds up searches on frequently queried columns
CREATE INDEX IF NOT EXISTS idx_captures_case ON captures(case_id);
CREATE INDEX IF NOT EXISTS idx_tags_capture  ON tags(capture_id);
CREATE INDEX IF NOT EXISTS idx_hits_capture  ON selector_hits(capture_id);
"""


# ─── Connection factory ───────────────────────────────────────────────────────

def get_connection(data_dir: str) -> sqlite3.Connection:
    """
    Open (or create) the database and return a connection.

    TEACHABLE MOMENT — row_factory:
      Setting row_factory = sqlite3.Row makes every row behave like a
      dictionary: you can do row["url"] instead of row[2].
      This makes code much more readable and maintainable.
    """
    db_path = get_db_path(data_dir)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    # TEACHABLE MOMENT — PRAGMA foreign_keys:
    #   SQLite doesn't enforce foreign keys by default!
    #   You must explicitly enable them per connection.
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(data_dir: str) -> None:
    """Create all tables if they don't already exist."""
    os.makedirs(data_dir, exist_ok=True)
    conn = get_connection(data_dir)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


# ─── LIKE escape helper ───────────────────────────────────────────────────────

def _escape_like(query: str) -> str:
    """
    Escape SQL LIKE wildcard characters in a search query.

    TEACHABLE MOMENT — LIKE wildcard injection (MED-01):
      SQLite's LIKE operator treats % (any sequence) and _ (any single char)
      as wildcards. If a user searches for "100%" the unescaped % becomes a
      wildcard that matches everything. Worse, "_secret_key" matches any row
      whose value has characters around "secret_key", leaking data.

      We escape those characters and add ESCAPE '\\' to the SQL clause so
      SQLite treats them literally. We also escape \\ first to avoid
      double-escaping already-escaped characters.
    """
    return query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ─── Case CRUD ────────────────────────────────────────────────────────────────

def create_case(data_dir: str, name: str, description: str = "") -> int:
    """Insert a new investigation case. Returns the new case ID."""
    now = _utcnow()
    conn = get_connection(data_dir)
    try:
        cur = conn.execute(
            "INSERT INTO cases (name, description, created_at, updated_at) VALUES (?,?,?,?)",
            (name, description, now, now),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def list_cases(data_dir: str) -> list:
    conn = get_connection(data_dir)
    try:
        rows = conn.execute(
            "SELECT c.*, COUNT(cap.id) AS capture_count "
            "FROM cases c "
            "LEFT JOIN captures cap ON cap.case_id = c.id "
            "GROUP BY c.id ORDER BY c.created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_case(data_dir: str, case_id: int) -> dict | None:
    conn = get_connection(data_dir)
    try:
        row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_case_by_name(data_dir: str, name: str) -> dict | None:
    conn = get_connection(data_dir)
    try:
        row = conn.execute("SELECT * FROM cases WHERE name=?", (name,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_case(data_dir: str, case_id: int) -> None:
    conn = get_connection(data_dir)
    try:
        conn.execute("DELETE FROM cases WHERE id=?", (case_id,))
        conn.commit()
    finally:
        conn.close()


# ─── Capture CRUD ─────────────────────────────────────────────────────────────

def save_capture(data_dir: str, case_id: int, url: str, title: str,
                 html_file: str, sha256_hash: str, status_code: int,
                 content_type: str, note: str = "") -> int:
    now = _utcnow()
    conn = get_connection(data_dir)
    try:
        cur = conn.execute(
            """INSERT INTO captures
               (case_id, url, title, html_file, sha256_hash, status_code, content_type, note, captured_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (case_id, url, title, html_file, sha256_hash, status_code, content_type, note, now),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_captures(data_dir: str, case_id: int) -> list:
    conn = get_connection(data_dir)
    try:
        rows = conn.execute(
            "SELECT * FROM captures WHERE case_id=? ORDER BY captured_at DESC",
            (case_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_capture(data_dir: str, capture_id: int) -> dict | None:
    conn = get_connection(data_dir)
    try:
        row = conn.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def update_capture_note(data_dir: str, capture_id: int, note: str) -> None:
    conn = get_connection(data_dir)
    try:
        conn.execute("UPDATE captures SET note=? WHERE id=?", (note, capture_id))
        conn.commit()
    finally:
        conn.close()


def delete_capture(data_dir: str, capture_id: int) -> None:
    conn = get_connection(data_dir)
    try:
        conn.execute("DELETE FROM captures WHERE id=?", (capture_id,))
        conn.commit()
    finally:
        conn.close()


# ─── Tags ─────────────────────────────────────────────────────────────────────

def add_tag(data_dir: str, capture_id: int, label: str) -> None:
    conn = get_connection(data_dir)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO tags (capture_id, label) VALUES (?,?)",
            (capture_id, label.lower().strip()),
        )
        conn.commit()
    finally:
        conn.close()


def get_tags(data_dir: str, capture_id: int) -> list[str]:
    conn = get_connection(data_dir)
    try:
        rows = conn.execute(
            "SELECT label FROM tags WHERE capture_id=?", (capture_id,)
        ).fetchall()
        return [r["label"] for r in rows]
    finally:
        conn.close()


def remove_tag(data_dir: str, capture_id: int, label: str) -> None:
    conn = get_connection(data_dir)
    try:
        conn.execute(
            "DELETE FROM tags WHERE capture_id=? AND label=?", (capture_id, label)
        )
        conn.commit()
    finally:
        conn.close()


# ─── Selectors ────────────────────────────────────────────────────────────────

def add_selector(data_dir: str, case_id: int, keyword: str, is_regex: bool = False) -> int:
    now = _utcnow()
    conn = get_connection(data_dir)
    try:
        cur = conn.execute(
            "INSERT INTO selectors (case_id, keyword, is_regex, created_at) VALUES (?,?,?,?)",
            (case_id, keyword, int(is_regex), now),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_selectors(data_dir: str, case_id: int) -> list:
    conn = get_connection(data_dir)
    try:
        rows = conn.execute(
            "SELECT * FROM selectors WHERE case_id=? ORDER BY created_at",
            (case_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def save_selector_hit(data_dir: str, selector_id: int, capture_id: int, context: str) -> None:
    conn = get_connection(data_dir)
    try:
        conn.execute(
            "INSERT INTO selector_hits (selector_id, capture_id, context) VALUES (?,?,?)",
            (selector_id, capture_id, context),
        )
        conn.commit()
    finally:
        conn.close()


def get_selector_hits(data_dir: str, case_id: int) -> list:
    conn = get_connection(data_dir)
    try:
        rows = conn.execute(
            """SELECT sh.*, s.keyword, s.is_regex, cap.url, cap.title, cap.captured_at
               FROM selector_hits sh
               JOIN selectors s   ON s.id  = sh.selector_id
               JOIN captures  cap ON cap.id = sh.capture_id
               WHERE s.case_id = ?
               ORDER BY cap.captured_at DESC""",
            (case_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ─── Full-text search ─────────────────────────────────────────────────────────

def search_captures(data_dir: str, case_id: int, query: str) -> list:
    """
    TEACHABLE MOMENT — SQL LIKE vs FTS:
      We use LIKE here for simplicity. A production tool would use SQLite's
      Full-Text Search (FTS5) extension for much faster, ranked searches:
        CREATE VIRTUAL TABLE captures_fts USING fts5(url, title, note);
      LIKE scans every row; FTS5 uses an inverted index.

    TEACHABLE MOMENT — LIKE wildcard injection (MED-01 fix):
      We call _escape_like() to neutralise % and _ metacharacters in the
      query string, then pass ESCAPE '\\' in the SQL so SQLite interprets
      our escaped characters literally.
    """
    safe   = _escape_like(query)
    pattern = f"%{safe}%"
    conn = get_connection(data_dir)
    try:
        rows = conn.execute(
            """SELECT c.*, GROUP_CONCAT(t.label, ',') AS tags
               FROM captures c
               LEFT JOIN tags t ON t.capture_id = c.id
               WHERE c.case_id = ?
                 AND (   c.url   LIKE ? ESCAPE '\\'
                      OR c.title LIKE ? ESCAPE '\\'
                      OR c.note  LIKE ? ESCAPE '\\'
                      OR t.label LIKE ? ESCAPE '\\')
               GROUP BY c.id
               ORDER BY c.captured_at DESC""",
            (case_id, pattern, pattern, pattern, pattern),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
