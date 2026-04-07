# 🔍 InvestiTrack

**An open-source OSINT web evidence tracker — inspired by [Hunchly](https://hunch.ly)**

InvestiTrack helps cybersecurity analysts, investigators, and researchers **capture, hash, tag, and report on web evidence** — all stored locally on your machine.

---

## What Is This Tool For?

When you're investigating a threat actor, tracking a phishing campaign, or doing vulnerability research, you visit dozens of web pages. Without a tool like this, you:

- Forget which URLs you visited
- Lose evidence when pages are taken down
- Have no proof that content was unmodified at collection time

InvestiTrack solves this by automatically:

1. **Saving the full HTML** of every page you manually capture
2. **Computing a SHA-256 hash** — a cryptographic fingerprint proving the content hasn't changed
3. **Organizing captures into cases** — one case per investigation
4. **Running keyword selectors** — auto-alert when pages mention terms like "admin", specific IPs, or credential patterns
5. **Generating court-ready HTML and JSON reports**

---

## 📚 Teachable Moments — Core Concepts

### 1. What is OSINT?

**Open Source Intelligence (OSINT)** is the practice of collecting information from publicly available sources: websites, social media, DNS records, job postings, forums, etc. It's a core skill in:

- **Threat intelligence** — profiling adversaries before they attack you
- **Penetration testing** — reconnaissance before an engagement
- **Incident response** — understanding what an attacker was doing
- **Law enforcement / journalism** — documenting evidence

### 2. Why SHA-256 Hashing?

```
SHA-256("Hello, World!") = dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986d
SHA-256("Hello, World?") = 4b5e7f1...  ← completely different
```

SHA-256 is a **one-way cryptographic hash function**. Given the same input, it always produces the same 64-character hex string. Change even one character and the output is totally different.

**Why this matters in forensics:** When you capture a web page, you hash its raw bytes. Later, you can re-hash the saved file and compare. If the hashes match → evidence is unmodified. If they don't → someone (or something) changed the file.

This is the same principle used in:
- Digital forensics (FTK, EnCase verify disk images with MD5/SHA-256)
- Software distribution (checksum files next to downloads)
- Blockchain (each block contains the hash of the previous block)

### 3. SQLite — Local Forensic Database

All case data lives in `~/.investigtrack/investigtrack.db` — a single file. Why SQLite?

- **No server needed** — it's just a file
- **Portable** — copy the file to preserve your entire investigation
- **Standard SQL** — query your evidence with SQL if needed:
  ```sql
  SELECT url, sha256_hash, captured_at FROM captures
  WHERE note LIKE '%phishing%'
  ORDER BY captured_at DESC;
  ```
- **Foreign keys** enforce data integrity (a capture can't exist without a case)

### 4. Keyword Selectors (Plain Text + Regex)

Selectors let you define keywords to hunt for automatically on every captured page.

**Plain text example:** keyword = `admin login`  
Matches any page containing that exact phrase.

**Regex examples:**

| Pattern | What It Finds |
|---|---|
| `\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b` | IPv4 addresses |
| `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}` | Email addresses |
| `(?:password\|passwd\|pwd)\s*[=:]\s*\S+` | Credential leaks |
| `(?:api_key\|apikey\|api-key)\s*[=:]\s*\S+` | API key leaks |
| `-----BEGIN (RSA\|EC\|OPENSSH) PRIVATE KEY-----` | Exposed private keys |

Regex is one of the most powerful skills in cybersecurity. Learning it pays off across log analysis, IDS rules, grep, and code auditing.

### 5. Flask Web Dashboard

The dashboard runs at `http://localhost:8080` — a local web server that only your machine can reach. 

**Why a web dashboard instead of a GUI?**
- Works on any OS (Windows, macOS, Linux) and in headless servers
- HTML/CSS/JS skills transfer directly to web app pentesting
- Easy to extend with JavaScript for dynamic features

### 6. Proxy Support (Tor Integration)

Every capture command accepts `--proxy socks5://127.0.0.1:9050`. This routes the HTTP request through **Tor**, giving you anonymity when capturing sensitive pages.

```bash
# Start Tor (Linux/macOS):
tor &

# Capture through Tor:
investigtrack capture --case 1 --url http://someonion.onion --proxy socks5://127.0.0.1:9050
```

**How Tor works (simplified):**
1. Your request enters the Tor network encrypted
2. It bounces through 3 relays (guard → middle → exit)
3. The exit node makes the final request to the target
4. The target sees the exit node's IP, not yours

### 7. JSON Export → SIEM Integration

The JSON export is designed to be fed into security tools:

```bash
# Extract all captured URLs with jq:
jq '.captures[].url' case_1_export.json

# Find all selector hits:
jq '.selector_hits[] | {keyword, url: .url, context}' case_1_export.json

# Import into Elasticsearch:
cat case_1_export.json | python -c "
import json, sys
data = json.load(sys.stdin)
for cap in data['captures']:
    print(json.dumps(cap))
" | curl -s -X POST http://localhost:9200/_bulk --data-binary @-
```

---

## 🚀 Quick Start

### Install

```bash
git clone https://github.com/YOUR_USERNAME/investigtrack.git
cd investigtrack
pip install -r requirements.txt
pip install -e .   # creates the 'investigtrack' CLI command
```

### Launch the Web Dashboard

```bash
investigtrack dashboard --port 8080
# Open http://localhost:8080 in your browser
```

### CLI Workflow

```bash
# 1. Create an investigation case
investigtrack case new --name "Op: PhishNet" --desc "Phishing campaign tracking"

# 2. Add keyword selectors
investigtrack selector add --case 1 --keyword "login"
investigtrack selector add --case 1 --keyword "\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b" --regex

# 3. Capture URLs
investigtrack capture --case 1 --url https://example.com --tags phishing,c2 --note "Suspected C2 panel"

# 4. Search your captures
investigtrack search --case 1 --query "login panel"

# 5. Verify evidence integrity
investigtrack verify --capture 1

# 6. Generate a report
investigtrack report --case 1 --format html --output ./report.html
investigtrack report --case 1 --format json --output ./export.json

# 7. List all cases
investigtrack case list
```

---

## 📁 Project Structure

```
investigtrack/
├── investigtrack/          # Python package
│   ├── __init__.py         # Package metadata & version
│   ├── __main__.py         # Enables: python -m investigtrack
│   ├── database.py         # SQLite data layer — all DB operations
│   ├── capture.py          # Core capture engine (fetch, hash, save, selectors)
│   ├── dashboard.py        # Flask web server routes
│   ├── report.py           # HTML + JSON report generators
│   └── cli.py              # argparse CLI interface
│
├── templates/              # Jinja2 HTML templates
│   ├── base.html           # Shared layout (navbar, alerts)
│   ├── index.html          # Case list page
│   ├── new_case.html       # Create case form
│   ├── case.html           # Case detail + captures table
│   ├── capture_detail.html # Single capture view
│   └── report.html         # Standalone HTML report
│
├── static/
│   └── css/app.css         # Dashboard stylesheet
│
├── tests/
│   └── test_core.py        # pytest test suite
│
├── requirements.txt        # Python dependencies
├── setup.py                # pip package installer
└── README.md               # This file
```

---

## 🧪 Running Tests

```bash
pip install pytest
pytest tests/ -v
```

Tests cover:
- Case creation and uniqueness constraints
- Capture storage and retrieval
- Tag deduplication
- Selector creation
- Full-text search
- SHA-256 integrity verification (including tamper detection)
- Cascade deletes

---

## 🔒 Security & Privacy

- **All data is local.** Nothing is sent to any cloud service.
- **No cookies or sessions** are tracked by the dashboard.
- **Use a VPN or Tor** when investigating sensitive targets to protect your IP.
- **Encrypt your data directory** (`~/.investigtrack/`) using tools like VeraCrypt or LUKS for sensitive investigations.
- **Never run the dashboard with `debug=True`** in any environment others can reach — Flask's debug mode exposes a Python console.

---

## 🔗 Comparison with Hunchly

| Feature | Hunchly | InvestiTrack |
|---|---|---|
| Automatic browser capture | ✅ Chrome extension | ❌ Manual URL entry (CLI/dashboard) |
| SHA-256 hashing | ✅ | ✅ |
| Case management | ✅ | ✅ |
| Keyword selectors | ✅ (with regex) | ✅ (with regex) |
| Tags & notes | ✅ | ✅ |
| HTML reports | ✅ | ✅ |
| JSON export | ✅ | ✅ |
| Tor/proxy support | ✅ | ✅ |
| Web dashboard | ✅ | ✅ |
| Open source | ❌ | ✅ |
| Cost | $129.99/year | Free |

The key difference: Hunchly's Chrome extension passively captures every page you visit. InvestiTrack requires you to explicitly submit URLs. Adding browser-extension capture is a natural next step — look into Chrome Extension Manifest V3 development.

---

## 🗺 Possible Next Steps

- [ ] Browser extension to auto-capture visited URLs
- [ ] Screenshot capture with Playwright (`pip install playwright`)
- [ ] EXIF metadata extraction from images (`pip install pillow`)
- [ ] GPG signing of evidence packages
- [ ] Elasticsearch export integration
- [ ] Dark web (`.onion`) capture via Tor
- [ ] Timeline visualization with D3.js
- [ ] Maltego transform integration

---

## 📖 Further Learning

- [OSINT Framework](https://osintframework.com/) — directory of 500+ OSINT tools
- [Bellingcat's Online Investigation Toolkit](https://bellingcat.gitbook.io/toolkit/) — curated tools used by professional investigators
- [regex101.com](https://regex101.com/) — interactive regex tester with explanations
- [SQLite Tutorial](https://www.sqlitetutorial.net/) — master the database powering this tool
- [Flask Quickstart](https://flask.palletsprojects.com/en/3.0.x/quickstart/) — understand the web dashboard

---

*Built as an educational OSINT tool. Use responsibly and within legal and ethical boundaries.*
