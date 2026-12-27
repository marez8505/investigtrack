"""
report.py — Report Generator
==============================
TEACHABLE MOMENT:
  Evidence reports serve two purposes:
    1. Human-readable summary for analysts, clients, or courts
    2. Machine-readable export (JSON) for import into other tools
       like Elasticsearch, Splunk, or Maltego

  In a court context, a report must show:
    - What was collected (URL, title, timestamp)
    - When it was collected (UTC timestamp — always UTC in forensics)
    - That it hasn't been modified (SHA-256 hash)
    - Who collected it (analyst name / case name)

  Jinja2 is Python's most popular templating engine. The same engine
  powers Flask and Django web frameworks — a valuable skill to know.
"""

import json
import os
from datetime import datetime

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import database as db
from .urls import is_http_url


# ─── HTML Report ─────────────────────────────────────────────────────────────

def generate_html_report(data_dir: str, case_id: int,
                          template_dir: str, output_path: str) -> str:
    """
    Render a full HTML report for a case and write it to output_path.
    Returns the output path.
    """
    case      = db.get_case(data_dir, case_id)
    captures  = db.get_captures(data_dir, case_id)
    hits      = db.get_selector_hits(data_dir, case_id)
    selectors = db.get_selectors(data_dir, case_id)

    # Attach tags to each capture
    for cap in captures:
        cap["tags"] = db.get_tags(data_dir, cap["id"])

    # Group selector hits by capture_id for easy template lookup
    hits_by_capture: dict[int, list] = {}
    for h in hits:
        hits_by_capture.setdefault(h["capture_id"], []).append(h)

    # TEACHABLE MOMENT — Jinja2 Environment:
    #   FileSystemLoader tells Jinja2 where to find template files.
    #   autoescape=True automatically escapes HTML special characters
    #   (< > & " ') to prevent XSS if user-provided data is rendered.
    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["is_http_url"] = is_http_url
    template = env.get_template("report.html")

    html = template.render(
        case=case,
        captures=captures,
        hits_by_capture=hits_by_capture,
        selectors=selectors,
        generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        total_captures=len(captures),
        total_hits=len(hits),
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path


# ─── JSON Export ─────────────────────────────────────────────────────────────

def generate_json_export(data_dir: str, case_id: int, output_path: str) -> str:
    """
    Export all case data as structured JSON.

    TEACHABLE MOMENT — JSON in OSINT/cybersecurity:
      JSON exports allow you to pipe data into:
        - Elasticsearch / Kibana  → visualize investigation data
        - Splunk                  → correlate with SIEM events
        - Maltego                 → graph relationships between entities
        - Python scripts          → automate further analysis
        - jq (command-line tool)  → quick field extraction in terminal

      Example jq one-liner to extract all URLs from an export:
        jq '.captures[].url' case_export.json
    """
    case      = db.get_case(data_dir, case_id)
    captures  = db.get_captures(data_dir, case_id)
    selectors = db.get_selectors(data_dir, case_id)
    hits      = db.get_selector_hits(data_dir, case_id)

    for cap in captures:
        cap["tags"] = db.get_tags(data_dir, cap["id"])

    payload = {
        "export_generated_at": datetime.utcnow().isoformat() + "Z",
        "tool": "InvestiTrack",
        "case": case,
        "captures": captures,
        "selectors": selectors,
        "selector_hits": hits,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)

    return output_path
