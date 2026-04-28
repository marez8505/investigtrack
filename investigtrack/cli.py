"""
cli.py — Command-Line Interface
=================================
TEACHABLE MOMENT — argparse vs click:
  Python's argparse (standard library) and the third-party 'click' library
  both build CLI tools. We use argparse here because it's built-in (no extra
  install) and is a core skill for any Python developer.

  argv parsing flow:
    python -m investigtrack capture --case 1 --url https://example.com
      └→ sys.argv = ['...', 'capture', '--case', '1', '--url', 'https://...']
      └→ argparse routes to the 'capture' subcommand handler

  In production OSINT tools you'd likely use Click for its cleaner API
  and automatic help text generation.
"""

import argparse
import json
import os
import sys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="investigtrack",
        description="InvestiTrack — OSINT Web Evidence Tracker (inspired by Hunchly)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  investigtrack case new  --name "Op: ShadowFox" --desc "Threat actor research"
  investigtrack case list
  investigtrack capture   --case 1 --url https://example.com --tags malware,c2 --note "C2 panel"
  investigtrack search    --case 1 --query "login panel"
  investigtrack verify    --capture 3
  investigtrack selector  add --case 1 --keyword "admin" --regex
  investigtrack report    --case 1 --format html --output ./report.html
  investigtrack dashboard --port 8080
        """,
    )
    parser.add_argument(
        "--data-dir",
        default=os.path.expanduser("~/.investigtrack"),
        help="Data directory (default: ~/.investigtrack)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # ── case ──────────────────────────────────────────────────────────────────
    case_p   = sub.add_parser("case", help="Manage investigation cases")
    case_sub = case_p.add_subparsers(dest="case_action", required=True)

    case_new = case_sub.add_parser("new", help="Create a new case")
    case_new.add_argument("--name", required=True, help="Unique case name")
    case_new.add_argument("--desc", default="", help="Case description")

    case_sub.add_parser("list", help="List all cases")

    case_del = case_sub.add_parser("delete", help="Delete a case")
    case_del.add_argument("--id", type=int, required=True, dest="case_id")

    # ── capture ───────────────────────────────────────────────────────────────
    cap_p = sub.add_parser("capture", help="Capture a URL")
    cap_p.add_argument("--case",  type=int, required=True, dest="case_id")
    cap_p.add_argument("--url",   required=True)
    cap_p.add_argument("--tags",  default="", help="Comma-separated tags")
    cap_p.add_argument("--note",  default="")
    cap_p.add_argument(
        "--proxy", default="",
        help="Optional proxy, e.g. socks5://127.0.0.1:9050 for Tor"
    )

    # ── search ────────────────────────────────────────────────────────────────
    srch_p = sub.add_parser("search", help="Search captures in a case")
    srch_p.add_argument("--case",  type=int, required=True, dest="case_id")
    srch_p.add_argument("--query", required=True)

    # ── verify ────────────────────────────────────────────────────────────────
    ver_p = sub.add_parser("verify", help="Verify SHA-256 integrity of a capture")
    ver_p.add_argument("--capture", type=int, required=True, dest="capture_id")

    # ── selector ──────────────────────────────────────────────────────────────
    sel_p   = sub.add_parser("selector", help="Manage keyword selectors")
    sel_sub = sel_p.add_subparsers(dest="sel_action", required=True)

    sel_add = sel_sub.add_parser("add", help="Add a selector keyword")
    sel_add.add_argument("--case",    type=int, required=True, dest="case_id")
    sel_add.add_argument("--keyword", required=True)
    sel_add.add_argument("--regex",   action="store_true", help="Treat keyword as regex")

    sel_list = sel_sub.add_parser("list", help="List selectors for a case")
    sel_list.add_argument("--case", type=int, required=True, dest="case_id")

    # ── report ────────────────────────────────────────────────────────────────
    rep_p = sub.add_parser("report", help="Generate a case report")
    rep_p.add_argument("--case",   type=int, required=True, dest="case_id")
    rep_p.add_argument("--format", choices=["html", "json"], default="html")
    rep_p.add_argument("--output", required=True, help="Output file path")

    # ── dashboard ─────────────────────────────────────────────────────────────
    dash_p = sub.add_parser("dashboard", help="Launch the web dashboard")
    dash_p.add_argument("--port", type=int, default=8080)
    dash_p.add_argument("--host", default="127.0.0.1")

    return parser


def run_cli() -> None:
    """
    Entry point: parse args and dispatch to the correct handler.

    TEACHABLE MOMENT — separation of concerns:
      run_cli() only parses arguments and calls the right function.
      All business logic lives in capture.py, database.py, etc.
      This makes each module independently testable.
    """
    # Import here to avoid circular imports at module load time
    from . import database as db
    from .capture import capture_url, verify_integrity
    from .report import generate_html_report, generate_json_export
    from . import __version__

    parser = build_parser()
    args   = parser.parse_args()

    data_dir = os.path.abspath(args.data_dir)
    db.init_db(data_dir)

    # Determine template/static dirs relative to this package
    pkg_dir      = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(pkg_dir)
    template_dir = os.path.join(project_root, "templates")
    static_dir   = os.path.join(project_root, "static")

    # ── Dispatch ──────────────────────────────────────────────────────────────

    if args.command == "case":
        if args.case_action == "new":
            cid = db.create_case(data_dir, args.name, args.desc)
            print(f"[+] Case created  →  ID={cid}  Name='{args.name}'")

        elif args.case_action == "list":
            cases = db.list_cases(data_dir)
            if not cases:
                print("No cases yet. Run: investigtrack case new --name 'My Case'")
                return
            _print_table(
                ["ID", "Name", "Captures", "Created"],
                [[c["id"], c["name"], c["capture_count"], c["created_at"][:19]] for c in cases],
            )

        elif args.case_action == "delete":
            db.delete_case(data_dir, args.case_id)
            print(f"[+] Case {args.case_id} deleted.")

    elif args.command == "capture":
        case = db.get_case(data_dir, args.case_id)
        if not case:
            print(f"[-] Case {args.case_id} not found.")
            sys.exit(1)

        # LOW-01 fix: validate URL through security.py before calling capture_url.
        # Previously the CLI bypassed validate_url, so SSRF checks were skipped
        # entirely for command-line invocations.
        from .security import validate_url
        ok, err = validate_url(args.url)
        if not ok:
            print(f"[-] Invalid URL: {err}")
            sys.exit(1)

        tags      = [t.strip() for t in args.tags.split(",") if t.strip()]
        selectors = db.get_selectors(data_dir, args.case_id)
        proxies   = {"http": args.proxy, "https": args.proxy} if args.proxy else None

        print(f"[*] Capturing: {args.url}")
        result = capture_url(
            data_dir=data_dir,
            case_id=args.case_id,
            url=args.url,
            tags=tags,
            note=args.note,
            selectors=selectors,
            proxies=proxies,
        )
        print(f"[+] Captured  →  ID={result['capture_id']}  Status={result['status_code']}")
        print(f"    Title    : {result['title'] or '(no title)'}")
        print(f"    SHA-256  : {result['sha256']}")
        print(f"    HTML file: {result['html_file']}")
        if result["selector_hits"]:
            print(f"[!] Selector hits ({len(result['selector_hits'])}):")
            for h in result["selector_hits"]:
                print(f"    [{h['keyword']}] {h['context']}")

    elif args.command == "search":
        results = db.search_captures(data_dir, args.case_id, args.query)
        print(f"[*] Search results for '{args.query}' in case {args.case_id}: {len(results)} found\n")
        for r in results:
            print(f"  [{r['id']}] {r['title'] or '(no title)'}")
            print(f"       URL    : {r['url']}")
            print(f"       Captured: {r['captured_at'][:19]}")
            print(f"       Tags   : {r.get('tags') or '—'}")
            print()

    elif args.command == "verify":
        result = verify_integrity(data_dir, args.capture_id)
        if result.get("valid"):
            print(f"[✓] INTEGRITY OK  — Capture {args.capture_id}")
            print(f"    URL          : {result['url']}")
            print(f"    SHA-256      : {result['stored_hash']}")
        else:
            print(f"[✗] INTEGRITY FAIL — Capture {args.capture_id}")
            print(f"    Stored hash  : {result.get('stored_hash', 'N/A')}")
            print(f"    Current hash : {result.get('current_hash', 'N/A')}")
            print(f"    Error        : {result.get('error', 'Hash mismatch — file may have been modified!')}")

    elif args.command == "selector":
        if args.sel_action == "add":
            sid = db.add_selector(data_dir, args.case_id, args.keyword, args.regex)
            kind = "regex" if args.regex else "plain"
            print(f"[+] Selector added  →  ID={sid}  Keyword='{args.keyword}'  Type={kind}")

        elif args.sel_action == "list":
            sels = db.get_selectors(data_dir, args.case_id)
            if not sels:
                print("No selectors for this case.")
                return
            _print_table(
                ["ID", "Keyword", "Regex", "Created"],
                [[s["id"], s["keyword"], bool(s["is_regex"]), s["created_at"][:19]] for s in sels],
            )

    elif args.command == "report":
        case = db.get_case(data_dir, args.case_id)
        if not case:
            print(f"[-] Case {args.case_id} not found.")
            sys.exit(1)

        out = os.path.abspath(args.output)
        if args.format == "html":
            generate_html_report(data_dir, args.case_id, template_dir, out)
        else:
            generate_json_export(data_dir, args.case_id, out)
        print(f"[+] Report written → {out}")

    elif args.command == "dashboard":
        from .dashboard import create_app
        app = create_app(data_dir, template_dir, static_dir)
        print(f"\n  InvestiTrack Dashboard")
        print(f"  ───────────────────────────────────────")
        print(f"  URL   :  http://{args.host}:{args.port}")
        print(f"  Data  :  {data_dir}")
        print(f"  Press Ctrl+C to stop\n")
        # TEACHABLE MOMENT — debug=False in production:
        #   Never run Flask with debug=True in a production environment.
        #   Debug mode exposes an interactive Python console to anyone
        #   who can reach the server — a serious security risk.
        app.run(host=args.host, port=args.port, debug=False)


# ─── Utility ──────────────────────────────────────────────────────────────────

def _print_table(headers: list, rows: list) -> None:
    """Simple ASCII table printer."""
    col_widths = [max(len(str(h)), max((len(str(r[i])) for r in rows), default=0))
                  for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in col_widths)
    sep = "  ".join("─" * w for w in col_widths)
    print(fmt.format(*headers))
    print(sep)
    for row in rows:
        print(fmt.format(*[str(v) for v in row]))
