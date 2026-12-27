# webaudit-kit

[![CI](https://github.com/Tonystark300398/webaudit-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Tonystark300398/webaudit-kit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)
![OWASP Top 10](https://img.shields.io/badge/OWASP%20Top%2010-2025-purple)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Website security auditing for sites **you own or are authorised to test**: HTTPS and TLS, security headers, cookie flags, exposed files and directory listings, a bounded crawler, authenticated scanning, YAML detection templates, and light, non-destructive probes for common web issues. Use it as a Python library, a command-line tool, or a PyQt6 desktop app. Reports export to PDF, HTML, JSON, TXT or SARIF.

Every finding is mapped to the [OWASP Top 10:2025](https://owasp.org/Top10/2025/), and reports group results by category.

It is an auditing aid, not a full penetration-testing suite: findings point to likely issues that should be confirmed by hand.

> **Authorised use only.** The advanced checks send crafted requests (for example harmless XSS and open-redirect probes). Scanning systems without permission may be illegal. See [SECURITY.md](SECURITY.md).

![Dashboard](docs/screenshot-dashboard.png)

## Install

Requires Python 3.10+.

```bash
pip install "webaudit-kit[all] @ git+https://github.com/Tonystark300398/webaudit-kit.git"
```

| Extra | Adds |
|---|---|
| *(none)* | library and `webaudit` CLI (`requests`, `beautifulsoup4`, `PyYAML`) |
| `[gui]` | desktop app (`PyQt6`) |
| `[pdf]` | PDF reports (`reportlab`) |
| `[all]` | both |

## Usage

### Command line

```bash
webaudit scan example.com                          # quick passive scan, summary on screen
webaudit scan example.com -p standard              # + crawl and detection templates
webaudit scan example.com -p full -f html -o report.html   # + active probes
webaudit scan example.com -p standard --depth 3 --max-pages 200 --delay 0.2
webaudit scan app.example.com -p standard \
    -H "Authorization: Bearer $TOKEN" -b "sessionid=$SID"  # authenticated scan
webaudit scan example.com -t ./my-templates        # add your own templates
webaudit scan example.com -f sarif -o results.sarif --fail-on high   # for CI
webaudit templates list
webaudit owasp                                     # what each OWASP category checks
webaudit templates validate ./my-templates
webaudit gui                                       # open the desktop app
```

| Profile | Runs |
|---|---|
| `quick` (default) | basic checks, cookie flags, TLS |
| `standard` | quick + crawler + detection templates |
| `full` | standard + active probes (reflected XSS, open redirect, SQL error signatures, CORS, sensitive files) |

Exit codes: `0` success, `1` report could not be written, `2` target unreachable or bad arguments, `3` a finding at or above `--fail-on` was found.

**Authenticated scanning.** Headers (`-H`) and cookies (`-b`) are sent only to the target host and its subdomains. Cookies are scoped to that domain and pinned so the site cannot replace them, and custom headers are removed if a redirect leaves the target. The crawler does not follow links that look like log-out links. Use a dedicated test account.

**SARIF.** `-f sarif` writes SARIF 2.1.0 with one rule per kind of finding and GitHub `security-severity` values, so results can be uploaded with `github/codeql-action/upload-sarif`. Locations are URLs, so code scanning lists them without a source preview.

### Desktop app

```bash
webaudit-gui
```

### Library

```python
from webaudit.core.findings import collect_findings
from webaudit.core.runner import ScanOptions, run_scan
from webaudit.reporting import ReportExporter

options = ScanOptions.profile("standard", max_depth=1, auth_cookies={"sessionid": "..."})
result = run_scan("example.com", options)
for finding in collect_findings(result):
    print(finding.severity.value, finding.title, finding.location)

ReportExporter(result).export_report("report.sarif", "sarif")
```

## OWASP Top 10:2025 coverage

Each finding carries an OWASP category (`owasp` in JSON, a tag and help link in SARIF, a column and a filter in the app, a summary table in every report). A scan from outside sees only what the site exposes over HTTP, so some categories can only be covered partly. Run `webaudit owasp` for the same table in the terminal.

![OWASP Top 10 page](docs/screenshot-owasp.png)

| Category | What webaudit-kit checks | Needs manual testing |
|---|---|---|
| A01 Broken Access Control | CORS misconfiguration, open redirects, POST forms without anti-CSRF tokens | Authorisation between users and roles (IDOR, privilege escalation) |
| A02 Security Misconfiguration | Security headers, Referrer-Policy, directory listing, exposed files and status pages, dangerous HTTP methods, server and framework banners | Cloud, container and server settings not visible over HTTP |
| A03 Software Supply Chain Failures | Known-vulnerable or end-of-life JavaScript libraries (jQuery, jQuery UI, Bootstrap, AngularJS, Lodash, Moment.js), disclosed CMS versions | Server-side dependencies, build pipelines |
| A04 Cryptographic Failures | HTTPS enforcement, HSTS, TLS certificate and protocols, mixed content, password forms over HTTP | Encryption at rest, key management |
| A05 Injection | Reflected XSS probes and SQL error signatures (Full scan) | Stored/DOM XSS, blind SQLi, command and template injection |
| A06 Insecure Design | Secrets in URLs, login forms that submit with GET | Business logic and threat modelling |
| A07 Authentication Failures | Session cookie flags, session IDs in URLs, Basic auth over HTTP | Password policy, brute-force protection, MFA |
| A08 Software or Data Integrity Failures | Third-party scripts and styles without Subresource Integrity | Deserialisation, update signing, CI/CD |
| A09 Security Logging & Alerting Failures | Missing security.txt | Logging and alerting are invisible from outside |
| A10 Mishandling of Exceptional Conditions | Stack traces and framework debug pages on error | Fail-open logic and error handling inside the app |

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

**Cookies** (`webaudit.core.cookies`): `Secure`, `HttpOnly` and `SameSite` on every cookie the site sets (from the start page, or every crawled page). Cookies whose names look like sessions or tokens are rated higher.

**TLS** (`webaudit.core.tls`): certificate trust and expiry (warns under 30 days), negotiated protocol and cipher, and whether TLS 1.0/1.1 are still accepted. If the local OpenSSL cannot offer TLS 1.0/1.1, that test is reported as *not tested*. A proxy or antivirus that inspects HTTPS on your machine makes every certificate look untrusted.

**Crawler** (`webaudit.core.crawler`): breadth-first, same origin only, honours `robots.txt` by default, limited by depth and page count, optional delay. It records status, title, query parameters and forms, and flags password forms over HTTP and POST forms without an anti-CSRF token.

**Detection templates** (`webaudit.core.templates`): small YAML files that describe one request and what to match. Nine are built in (exposed `.git`, `.env`, SQL dumps, config backups, `phpinfo()`, Apache `server-status`, Docker Compose files, public OpenAPI descriptions, missing `security.txt`). Write your own: see [docs/templates.md](docs/templates.md).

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
│  ├─ findings.py       # Finding model shared by GUI, CLI and reports
│  ├─ owasp.py          # OWASP Top 10:2025 categories and mapping
│  ├─ page_checks.py    # libraries, mixed content, SRI, banners on the start page
│  ├─ runner.py         # run_scan(): profiles and the order of checks
│  ├─ crawler.py        # bounded same-origin crawler
│  ├─ cookies.py        # cookie flag checks
│  ├─ tls.py            # certificate and protocol checks
│  ├─ templates.py      # YAML detection templates
│  ├─ http.py           # shared User-Agent and timeouts
│  ├─ status.py         # availability
│  ├─ checks.py         # HTTPS, headers, directory listing, server banner
│  ├─ scan.py           # basic scan: runs the checks and scores them
│  └─ advanced.py       # AdvancedScanner
├─ reporting/
│  ├─ exporter.py       # PDF / HTML / JSON / TXT / SARIF, raises ExportError
│  └─ sarif.py          # SARIF 2.1.0
├─ templates/           # built-in detection templates (*.yaml)
└─ gui/                 # optional PyQt6 app
   ├─ app.py            # `webaudit-gui` entry point
   ├─ workers.py        # scan thread and log bridge
   ├─ main_window.py    # dashboard, findings, headers, activity log
   ├─ settings_dialog.py # crawl limits, template folder, authentication
   ├─ theme.py          # colours and style sheet
   └─ widgets.py        # score gauge, severity tiles and badges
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
