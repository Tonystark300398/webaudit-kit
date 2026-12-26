# webaudit-kit

Basic website security auditing for sites **you own or are authorised to test**: availability, HTTPS, security headers, exposed directory listings, server banner disclosure, and light, non-destructive checks for common web issues. Use it as a Python library, a command-line tool, or a PyQt5 desktop app. Reports export to PDF, HTML, JSON or TXT.

> **Authorised use only.** The advanced checks send crafted requests (for example harmless XSS and open-redirect probes). Scanning systems without permission may be illegal. See [SECURITY.md](SECURITY.md).

The interface and report text are in Vietnamese.

## Install

Requires Python 3.10+.

```bash
pip install "webaudit-kit[all] @ git+https://github.com/Tonystark300398/webaudit-kit.git"
```

| Extra | Adds |
|---|---|
| *(none)* | library and `webaudit` CLI (`requests`, `beautifulsoup4`) |
| `[gui]` | desktop app (`PyQt5`) |
| `[pdf]` | PDF reports (`reportlab`) |
| `[all]` | both |

## Usage

### Command line

```bash
webaudit scan example.com                         # summary on screen
webaudit scan example.com -f json                 # JSON on stdout
webaudit scan example.com --advanced -f html -o report.html
webaudit gui                                      # open the desktop app
webaudit --help
```

Exit codes: `0` success, `1` report could not be written, `2` target unreachable or bad arguments.

### Desktop app

```bash
webaudit-gui
```

### Library

```python
from webaudit.core import run_basic_scan
from webaudit.core.advanced import AdvancedScanner
from webaudit.reporting import ReportExporter

result = run_basic_scan("example.com")
print(result["score"], result["warnings"])

result["advanced"] = AdvancedScanner(result["url"]).scan_all()
ReportExporter(result).export_report("report.json", "json")
```

## What it checks

**Basic scan** (`webaudit.core.scan.run_basic_scan`)
- Status: online/offline, HTTP code, response time, final URL after redirects
- HTTPS: whether the site ends up on HTTPS
- Security headers: `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`
- Directory listing on common paths (`/admin/`, `/uploads/`, `/backup/`…)
- Server version disclosure via the `Server` header
- A 0–100 score with warnings and recommendations

| Check | Points |
|---|---|
| HTTPS | 30 |
| Each security header | 10 (40 total) |
| No directory listing | 15 |
| Server banner hidden | 15 (10 if only the name shows, 5 if the version shows) |

**Advanced scan** (`webaudit.core.advanced.AdvancedScanner`)
- Dangerous HTTP methods, sensitive files (`.env`, `.git/config`…), information leakage, SQL error signatures, CORS configuration
- Basic reflected XSS probe
- Open redirect probe
- Directory listing
- Basic configuration checks

## Project layout

```
src/webaudit/
├─ cli.py               # `webaudit` command
├─ core/                # scanning logic, no GUI dependency
│  ├─ http.py           # shared User-Agent and timeouts
│  ├─ status.py         # availability
│  ├─ checks.py         # HTTPS, headers, directory listing, server banner
│  ├─ scan.py           # basic scan: runs the checks and scores them
│  └─ advanced.py       # AdvancedScanner
├─ reporting/
│  └─ exporter.py       # PDF / HTML / JSON / TXT, raises ExportError
└─ gui/                 # optional PyQt5 app
   ├─ app.py            # `webaudit-gui` entry point
   ├─ workers.py        # QThreads that call webaudit.core
   ├─ main_window.py
   ├─ themes.py
   └─ components/
tests/                  # pytest, network calls are faked
```

## Development

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install

ruff check . && ruff format --check .
mypy
pytest --cov=webaudit
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
