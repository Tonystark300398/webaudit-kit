# Website Scanner

A desktop tool (Python + PyQt5) that checks the basic security posture of a website **you own or are authorised to test**: availability, HTTPS, security headers, exposed directory listings, server banner disclosure, and a set of light, non-destructive checks for common web issues. Results can be exported to PDF, HTML, JSON or TXT.

> **Use only on sites you own or have written permission to test.** The advanced checks send crafted requests (for example harmless XSS / open-redirect probes). Scanning systems without permission may be illegal.

The interface is in Vietnamese.

## Features

**Basic scan**
- Status: online/offline, HTTP code, response time, final URL after redirects
- HTTPS: whether the site ends up on HTTPS
- Security headers: `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`
- Directory listing on common paths (`/admin/`, `/uploads/`, `/backup/`…)
- Server version disclosure via the `Server` header
- Security score with warnings and recommendations

**Advanced scan** (`CommonScanner`)
- Common issues: dangerous HTTP methods, sensitive files (`.env`, `.git/config`…), information leakage, basic SQL-injection error signatures, CORS configuration
- Basic reflected XSS probe
- Open redirect probe
- Directory listing
- Basic configuration checks

**Reports:** export the last scan to PDF, HTML, JSON or TXT.

## Getting started

Requires Python 3.10+.

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
python main.py
```

## Project structure

```
main.py                      # entry point
src/
├─ core/                     # scanning logic, no GUI dependency
│  ├─ status_checker.py      # availability, HTTP code, response time
│  ├─ basic_scanner.py       # HTTPS, headers, directory listing, server banner
│  └─ common_scanner.py      # advanced checks (CommonScanner)
├─ controllers/              # Qt threads so scans don't block the UI
│  ├─ basic_scan.py          # BasicScanThread: runs the basic scan + scoring
│  └─ advanced_scan.py       # AdvancedScanThread: runs CommonScanner
├─ gui/                      # PyQt5 window, widgets, theme
│  ├─ main_window.py
│  ├─ themes.py
│  └─ components/
└─ utils/
   └─ report_generator.py    # PDF / HTML / JSON / TXT export
tests/                       # pytest suite (network calls are faked)
```

## Testing

```bash
pip install -r requirements-dev.txt
pytest
```

`tests/test_core.py` covers the scanning logic with `requests` faked, so no network access is needed. `tests/test_gui_smoke.py` checks that the GUI modules, scan threads and report exporter load and work; the test that builds the main window is skipped automatically when Qt cannot start (for example on a headless machine without the offscreen plugin).
