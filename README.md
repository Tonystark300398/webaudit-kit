# webaudit-kit

[![CI](https://github.com/Tonystark300398/webaudit-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Tonystark300398/webaudit-kit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)
![OWASP Top 10](https://img.shields.io/badge/OWASP%20Top%2010-2025-purple)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

webaudit-kit is a website security scanner for sites **you own or are authorised to test**. It checks:

- HTTPS and TLS
- security headers and cookie flags
- exposed files and directory listings
- outdated JavaScript libraries

It can crawl a site (optionally rendering JavaScript), scan behind a login, run YAML detection templates and, in its most thorough mode, send active probes for reflected XSS, SQL errors and open redirects on every crawled page.

Every scan is rate-limited (10 requests per second by default) and can be locked to an allow-list of hosts. Forms are submitted only when you turn that on.

Every finding is mapped to the [OWASP Top 10:2025](https://owasp.org/Top10/2025/). You can use webaudit-kit as a command-line tool, a PyQt6 desktop app or a Python library. Reports export to HTML, PDF, JSON, TXT or SARIF.

**What it is not.** webaudit-kit finds *indicators* of vulnerabilities. It does not exploit them: no data extraction, no blind or time-based SQL injection, no session hijacking, no command execution. A finding is a lead to confirm by hand, and a clean report does not mean a site is secure. For a full assessment, combine it with an intercepting proxy and manual testing (see [Compared with other tools](#compared-with-other-tools)).

> **Authorised use only.** Scanning systems without permission may be illegal. The `full` profile sends attack-like strings, and with `--allow-form-submission` it also submits forms (see [What each profile sends](#what-each-profile-sends)). That can create records, lock accounts or trigger intrusion alerts. Read [SECURITY.md](SECURITY.md).

![Dashboard](docs/screenshot-dashboard.png)

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [What each profile sends](#what-each-profile-sends)
- [OWASP Top 10:2025 coverage](#owasp-top-102025-coverage)
- [Command line](#command-line)
- [Desktop app](#desktop-app)
- [Reports](#reports)
- [Library](#library)
- [Checks in detail](#checks-in-detail)
- [Compared with other tools](#compared-with-other-tools)
- [Known limitations](#known-limitations)
- [Project layout](#project-layout)
- [Development](#development)

## Install

Requires Python 3.10 or later.

```bash
pip install "webaudit-kit[all] @ git+https://github.com/Tonystark300398/webaudit-kit.git"
```

| Extra | Adds |
|---|---|
| *(none)* | library and `webaudit` CLI (`requests`, `beautifulsoup4`, `PyYAML`) |
| `[gui]` | desktop app (`PyQt6`) |
| `[pdf]` | PDF reports (`reportlab`) |
| `[browser]` | JavaScript crawling with headless Chromium (`playwright`); then run `python -m playwright install chromium` |
| `[all]` | GUI and PDF |

On Windows with a per-user install, the `webaudit` and `webaudit-gui` commands may not be on `PATH`. Use `py -m webaudit ...` instead; it works everywhere.

## Quick start

```bash
webaudit scan example.com                      # quick scan, summary on screen
webaudit scan example.com -p standard -f html -o report.html
webaudit scan staging.example.com -p full --scope staging.example.com --rate 5
webaudit gui                                   # desktop app
```

## What each profile sends

Pick the profile by how much load and risk the target can take, not by how many findings you want.

| Profile | Requests | Changes data on the target? | Use on |
|---|---|---|---|
| `quick` (default) | A few GETs to the start page (also used to fingerprint technologies, outdated JavaScript libraries and a WAF / CDN); one GET per common folder for directory listing; TLS handshakes | No | Any site you are allowed to test, including production |
| `standard` | `quick`, plus crawler GETs (up to `--max-pages`, same origin, `robots.txt` honoured), plus template GETs for sensitive paths (`/.env`, `/.git/config`, backups…) and error-handling URLs such as `/%ff`, plus **content discovery**: one GET per word of a wordlist (about 100 built in, or `--wordlist`), after two random paths that teach it the site's "not found" page | No. Only reads, never submits forms. | Production, ideally with `--delay` |
| `full` | `standard`, plus active probes on the parameters, links and forms of the start page and crawled pages (up to 20 pages, 40 parameters): an `OPTIONS` request; GETs for 18 sensitive file names; an `Origin: https://evil.com` CORS test; a random XSS marker with `" ' <`; a quote (`1'`, `1"`) after a harmless `1` to compare database errors; redirect targets on a `.invalid` host; one GET with an inert attack-like query string to see whether a WAF blocks it. **GET only, unless `--allow-form-submission`.** | Not by default: query strings can still reach code that writes (for example a search log). With `--allow-form-submission`, POST forms are really submitted, so contact or comment forms may store the strings, login forms may count failed attempts, and a WAF may block your IP. | Test or staging systems, or production with the owner's written approval |

None of the profiles follow a response further to exploit it. For example, a reflected payload is only compared as text and never run in a browser.

**Limits that apply to every profile:**
- `--rate` (default 10 requests per second; `0` means unlimited). When the server answers `429` or `503`, the scanner slows down, honouring `Retry-After`.
- `--scope` blocks every request, including redirects, to hosts outside the list. The target itself must be in it.
- `Ctrl+C` in the terminal, or **Stop** in the app, stops the scan before the next request.

## OWASP Top 10:2025 coverage

Each finding carries one OWASP category. It appears as `owasp` in JSON, as a tag and help link in SARIF, as a column and filter in the app, and in a summary table in every report. `webaudit owasp` prints this table in the terminal.

![OWASP Top 10 page](docs/screenshot-owasp.png)

| Category | What webaudit-kit checks | Profile | Needs manual testing |
|---|---|---|---|
| A01 Broken Access Control | POST forms without anti-CSRF tokens; CORS misconfiguration and open redirects | standard; full | Authorisation between users and roles (IDOR, privilege escalation), SSRF |
| A02 Security Misconfiguration | Security headers, `Referrer-Policy`, directory listing, server and framework banners, exposed files and status pages (templates), dangerous HTTP methods | quick, standard, full | Cloud, container and server settings not visible over HTTP |
| A03 Software Supply Chain Failures | Known-vulnerable or end-of-life JavaScript libraries on the start page (jQuery, jQuery UI, Bootstrap, AngularJS, Lodash, Moment.js), CMS version in the generator tag | quick | Server-side dependencies, build pipelines, package provenance |
| A04 Cryptographic Failures | HTTPS enforcement, HSTS, TLS certificate and protocols, mixed content, password forms over HTTP | quick, standard | Encryption at rest, key management |
| A05 Injection | Reflected XSS markers and SQL error signatures | full | Stored and DOM XSS, blind SQL injection, command, template and LDAP injection |
| A06 Insecure Design | Secrets in URLs, login forms that submit with GET | standard | Business logic and threat modelling |
| A07 Authentication Failures | Session cookie flags, session IDs in URLs, HTTP Basic authentication over plain HTTP | quick, standard | Password policy, brute-force protection, MFA, session expiry |
| A08 Software or Data Integrity Failures | Third-party scripts and stylesheets without Subresource Integrity | quick | Deserialisation, update signing, CI/CD integrity |
| A09 Security Logging & Alerting Failures | Missing `security.txt` | standard | Whether attacks are logged and alerted on |
| A10 Mishandling of Exceptional Conditions | Stack traces and framework debug pages on error | standard | Fail-open logic and error handling inside the application |

## Command line

```bash
# Profiles and crawl limits
webaudit scan example.com -p standard --depth 3 --max-pages 200 --delay 0.2
webaudit scan staging.example.com -p full -f html -o report.html
webaudit scan staging.example.com -p full --allow-form-submission --scope staging.example.com

# Single-page apps: render pages in headless Chromium (needs the [browser] extra)
webaudit scan app.example.com -p standard --render-js

# Authenticated scan (use a dedicated test account)
webaudit scan app.example.com -p standard \
    -H "Authorization: Bearer $TOKEN" -b "sessionid=$SID"

# Your own detection templates
webaudit scan example.com -p standard -t ./my-templates
webaudit templates list -t ./my-templates
webaudit templates validate ./my-templates

# CI: write SARIF and fail the job on high findings
webaudit scan staging.example.com -p standard -f sarif -o results.sarif --fail-on high

# CI with a baseline: fail only on findings that are new since the saved report
webaudit scan staging.example.com -p standard -f json -o baseline.json
webaudit scan staging.example.com -p standard --baseline baseline.json --fail-on medium

# Hide findings you have marked as false positive or accepted risk
webaudit scan example.com --triage triage.json

# Content discovery with your own wordlist and extensions
webaudit scan example.com -p standard --wordlist words.txt --extensions php,bak --max-words 2000

# Spreadsheet export, and a chat message when new findings appear
webaudit scan example.com -p standard -f csv -o findings.csv
webaudit scan example.com -p standard --baseline baseline.json \
    --notify-webhook https://hooks.slack.com/services/... --notify-on new

webaudit owasp            # coverage and limits per OWASP category
webaudit --help
```

| Option | Meaning |
|---|---|
| `-p quick\|standard\|full` | profile (see above) |
| `--crawl`, `--depth N`, `--max-pages N`, `--delay S`, `--ignore-robots` | crawler on/off and limits |
| `--render-js` | crawl with headless Chromium (needs `[browser]`) |
| `--rate N` | maximum requests per second, `0` = unlimited (default 10) |
| `--scope HOST` | allowed host, `*.domain` or CIDR range (repeatable) |
| `--allow-form-submission`, `-y` | let active probes submit POST forms; `-y` skips the confirmation |
| `-H "Name: value"`, `-b "name=value"` | header or cookie for an authenticated scan (repeatable) |
| `--templates`, `-t DIR` | run detection templates, add a template folder |
| `--advanced` | add the active probes to any profile |
| `--no-tls`, `--no-cookies` | skip those checks |
| `--no-recon` | skip technology, outdated-library and WAF / CDN fingerprinting |
| `--waf-probe` | send one inert attack-like request to see if a WAF blocks it (on in `full`) |
| `--discovery`, `--no-discovery` | content discovery on or off (on in `standard` and `full`) |
| `--wordlist FILE`, `--extensions LIST`, `--max-words N` | discovery wordlist, extensions to try, request cap (default 5000) |
| `--no-evidence` | do not keep request/response pairs in the report |
| `--notify-webhook URL`, `--notify-on always\|findings\|new` | post a summary to Slack, Discord, Teams or any JSON endpoint |
| `-f text\|json\|html\|pdf\|txt\|sarif\|csv`, `-o FILE` | output format and file |
| `--fail-on high\|medium\|low\|info\|never` | exit with code 3 when a finding at that level or worse exists |
| `--baseline REPORT.json` | compare with an earlier JSON report; `--fail-on` counts only new findings |
| `--triage FILE` | hide findings marked false positive or accepted in this triage file |
| `-v`, `-vv` | more logging |

Exit codes:
- `0` success
- `1` the report could not be written
- `2` target unreachable or out of scope, bad arguments or templates, or form submission not confirmed
- `3` `--fail-on` threshold reached
- `130` scan stopped with `Ctrl+C`

**How credentials are handled.** Headers (`-H`) and cookies (`-b`) go only to the target host and its subdomains:
- Cookies are bound to that domain and pinned, so a `Set-Cookie` from the site cannot replace them.
- Custom headers are removed when a redirect leaves the target.
- The crawler skips links that look like log-out links.
- Credentials are never written to reports.

## Desktop app

```bash
webaudit gui        # or: webaudit-gui, or: py -m webaudit gui
```

| Page | Shows |
|---|---|
| Dashboard | security score, target details, findings by severity, top findings |
| Findings | sortable table with severity, OWASP and text filters and a Status column (New, False positive, Accepted risk); details, fix and evidence; buttons to mark the selected finding |
| OWASP Top 10 | findings per category with what is checked; double-click to filter Findings |
| Site map | pages found by the crawler, with status, title and number of forms |
| Headers | each security header and its value |
| TLS & cookies | certificate, protocol and legacy TLS support; flags of every cookie |
| History | scans saved on this computer; double-click to reopen one |
| Activity log | live log of the scan |

**Settings** (top bar) holds the safety limits (request rate, allowed hosts, form submission), the crawl limits and JavaScript rendering, a template folder, and authentication headers and cookies. A line under the top bar says what the selected profile sends.

Before the first scan of a target, the app asks you to confirm that you are authorised to test it, and it asks again before any scan that submits forms. **Stop** ends a running scan. **Export report** saves any of the report formats.

Finished scans and triage marks are stored in `%APPDATA%\webaudit-kit` on Windows and `~/.local/share/webaudit-kit` elsewhere (override with `WEBAUDIT_HOME`). The app compares each scan with the previous scan of the same host and marks new findings.

## Reports

| Format | Contents | Typical use |
|---|---|---|
| HTML | executive summary, score, OWASP summary, findings with fixes and request/response evidence, technologies, content discovery, headers, TLS, cookies, site map | sharing with people |
| PDF | the same, paginated (needs `[pdf]`) | formal hand-over |
| TXT | plain-text version | email, tickets |
| JSON | summary, findings (with `owasp`, `rule_id`, `fingerprint`) and the raw scan data | scripts, dashboards, `--baseline` |
| CSV | one row per finding (severity, OWASP, location, fix, evidence, fingerprint), UTF-8 for Excel | spreadsheets, ticket imports |
| SARIF 2.1.0 | one rule per kind of finding, GitHub `security-severity`, OWASP tags and help links, stable fingerprints | GitHub code scanning, CI |

SARIF locations are URLs, so GitHub code scanning lists them without a source preview.

**Executive summary.** HTML, PDF and TXT reports open with an overall risk level (High, Medium, Low or Minimal, from the worst finding), one sentence for non-technical readers and the five most important issues with their fixes.

**Evidence.** For each finding the report keeps the request that found it and the server's answer (status, headers and the first 2 KB of the body). `Authorization`, `Cookie`, `Set-Cookie`, API-key headers and every header passed with `-H` are replaced by `[redacted]`. Turn it off with `--no-evidence`.

**Webhooks.** `--notify-webhook` posts counts and the titles of up to ten findings (never evidence) as `text` (Slack, Teams) and `content` (Discord). Only `https://` URLs are accepted, or `http://` to localhost.

**About the score.** The 0–100 risk score starts at 100 and loses points for every kind of finding, from every check:

| Worst severity of a rule | Points lost |
|---|---|
| High | 20 |
| Medium | 8 |
| Low | 3 |
| Info | 0 |

Each further occurrence of the same rule costs a quarter of that, so one missing header on 50 pages does not dominate. Findings marked false positive or accepted risk are left out. The earlier score from HTTPS, four headers, directory listing and the server banner is still in the JSON as `basic_score`.

## Library

```python
from webaudit.core import owasp
from webaudit.core.findings import collect_findings
from webaudit.core.runner import ScanOptions, run_scan
from webaudit.reporting import ReportExporter

options = ScanOptions.profile("standard", max_depth=1, auth_cookies={"sessionid": "..."})
result = run_scan("example.com", options, progress=print)

findings = collect_findings(result)  # add include_triaged=True to keep marked ones
print(result["score"])  # risk score from every finding
for f in findings:
    print(f.severity.value, f.owasp, f.title, f.location)
for row in owasp.summarise(findings):
    print(row.category.label, row.count)

ReportExporter(result).export_report("report.sarif", "sarif")
```

`run_scan` raises:
- `webaudit.core.scan.ScanError` when the target is unreachable or outside `scope`
- `webaudit.core.templates.TemplateError` for an invalid template
- `webaudit.core.browser.BrowserUnavailable` when `render_js` is set without Playwright
- `webaudit.core.runner.ScanCancelled` when the `cancel` event passed to it is set

`ScanOptions` also takes `rate`, `scope`, `allow_form_submission` and `render_js`. `webaudit.core.baseline.compare()` and `webaudit.core.triage.TriageStore` give the same baseline and triage features as the CLI.

## Checks in detail

**Basic checks** (`core/scan.py`, `core/checks.py`)
- availability, status code, response time and final URL
- whether the site ends up on HTTPS
- four security headers: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`
- directory listing on common folders (`/admin/`, `/uploads/`, `/backup/`…)
- `Server` banner

**Start page** (`core/page_checks.py`, one GET)
- vulnerable or end-of-life JavaScript libraries, recognised by version in the script URL
- CMS version in the generator meta tag
- mixed content on HTTPS pages
- cross-origin scripts and styles without Subresource Integrity
- `X-Powered-By`
- `Referrer-Policy`
- HTTP Basic authentication over plain HTTP

Libraries bundled into one file, or loaded without a version in their URL, are not recognised.

**Cookies** (`core/cookies.py`): `Secure`, `HttpOnly` and `SameSite` on every cookie set by the start page, or by every crawled page. Cookies whose names look like sessions or tokens are rated higher and mapped to A07.

**TLS** (`core/tls.py`)
- certificate trust and expiry (warns under 30 days)
- negotiated protocol and cipher
- whether TLS 1.0 and 1.1 are still accepted

If the local OpenSSL cannot offer TLS 1.0/1.1, that test is reported as *not tested*. An HTTPS-inspecting proxy or antivirus on your machine makes every certificate look untrusted; scan from another machine or from CI to check certificates.

**Crawler** (`core/crawler.py`)
- breadth-first and same-origin only
- honours `robots.txt` by default
- limited by depth and page count, with an optional delay
- records status, title, query parameters and forms on every page

By default it parses HTML only. With `--render-js`, each page is loaded in headless Chromium and the rendered HTML is parsed, so links built by single-page apps are found; requests the page makes to hosts outside `--scope` are blocked. From the crawl, webaudit-kit reports:
- password forms over HTTP
- login forms submitted with GET
- POST forms without an anti-CSRF token
- secrets in URLs
- session IDs in URLs

**Detection templates** (`core/templates.py`): YAML files that describe one request and what to match. Ten are built in:
- exposed `.git/config`, `.env`, SQL dumps, config backups and Docker Compose files
- `phpinfo()` and Apache `server-status` pages
- public OpenAPI descriptions
- missing `security.txt`
- stack traces and debug pages on error

Templates can only request paths on the target and use GET, HEAD, POST or OPTIONS. See [docs/templates.md](docs/templates.md).

**Active probes** (`core/advanced.py` and `core/probes.py`, `full` profile or `--advanced`):
- HTTP methods advertised in `Allow`
- 18 sensitive file names
- information leakage in responses
- CORS with a foreign `Origin`
- directory listing
- on the parameters, links and forms of the start page and crawled pages (POST forms only with `--allow-form-submission`):
  - **reflected XSS**: a random marker followed by `" ' <` is sent. A finding is raised only when the reflection lands in HTML text, an attribute or a script with the characters needed to break out of that context unencoded. The evidence shows the reflected snippet.
  - **SQL error disclosure**: the parameter is sent with `1`, then `1'` and `1"`. A finding is raised only when a specific database error appears after the quote and not after `1`.
  - **open redirect**: parameters named like `next`, `url` or `redirect` are pointed at `webaudit-redirect-test.invalid`, a domain that can never resolve.

## Compared with other tools

webaudit-kit is closest to a passive configuration scanner with a few light active checks. Use it next to these tools, not instead of them.

| Capability | webaudit-kit | Intercepting proxies (OWASP ZAP, Burp Suite) | Template scanners (Nuclei) | Server scanners (Nikto) | Exploit tools (sqlmap) |
|---|---|---|---|---|---|
| Passive header, cookie and TLS checks | ✅ | ✅ | ✅ (with templates) | partly | – |
| OWASP Top 10 mapping in reports | ✅ | ✅ | via tags | – | – |
| Crawl HTML pages | ✅ bounded | ✅ | – | – | – |
| Crawl JavaScript apps (headless browser) | ✅ optional | ✅ | – | – | – |
| Authenticated scanning | ✅ headers/cookies | ✅ incl. login scripts | ✅ | partly | ✅ |
| Technology and WAF fingerprinting, outdated JS libraries | ✅ passive | ✅ | ✅ | partly | – |
| Content discovery (wordlist) | ✅ soft-404 aware | ✅ | via templates | ✅ | – |
| Request/response evidence per finding | ✅ redacted | ✅ | ✅ | – | ✅ |
| Detection templates | ✅ 11 built in | add-ons | ✅ thousands, CVE-based | ✅ large database | – |
| Active injection testing | basic, context-aware, crawled pages | ✅ extensive | template-based | – | ✅ in depth |
| Rate limit and scope allow-list | ✅ | ✅ | ✅ | partly | partly |
| Baseline / new-findings-only in CI | ✅ | via add-ons | – | – | – |
| Mark false positives | ✅ | ✅ | – | – | – |
| Confirms and exploits vulnerabilities | – | partly | – | – | ✅ |
| Manual request editing and replay | – | ✅ | – | – | – |
| API testing (OpenAPI, GraphQL) | – | ✅ | partly | – | – |
| Desktop GUI | ✅ | ✅ | – | – | – |
| SARIF for CI | ✅ | via add-ons | ✅ | – | – |

## Known limitations

- JavaScript rendering needs Playwright and Chromium, and it is slower. Without it, content loaded by single-page apps is not discovered. With it, same-origin API calls the pages make (GET with query parameters) are probed too.
- Active probes test up to 20 pages and 40 parameters, and POST forms only when allowed. JSON request bodies and GraphQL are not tested.
- If HTTPS is intercepted on the scanning machine (antivirus web shield, corporate or ISP proxy), the TLS checks report that instead of the site's certificate; scan from another network for TLS results.
- XSS detection looks at the server's response only. DOM-based and stored XSS are not tested.
- SQL injection detection relies on database error messages; blind and time-based injection is not tested.
- A stopped scan cannot be resumed.
- Library detection relies on version numbers in script URLs or file banners, and the table of vulnerable versions covers only a few widely used libraries (jQuery, jQuery UI, Bootstrap, AngularJS, Lodash, Moment.js, Handlebars). Use a software composition analysis tool on the source for complete results.
- WAF detection reads headers, cookies and block pages; a WAF that hides itself is reported as "none seen", not as absent.
- Content discovery uses a short built-in list; bring a larger wordlist for a deeper search, and keep `--rate` low on production.
- Results are indicative: confirm every finding manually before reporting it. See [docs/validation.md](docs/validation.md) for a run against OWASP Juice Shop: what was found, missed and fixed.

## Project layout

```
src/webaudit/
├─ cli.py                 # `webaudit` command
├─ core/                  # scanning logic, no GUI dependency
│  ├─ runner.py           # run_scan(): profiles and the order of checks
│  ├─ findings.py         # Finding model and fingerprints, shared by GUI, CLI and reports
│  ├─ owasp.py            # OWASP Top 10:2025 categories and mapping
│  ├─ http.py             # shared session, rate limit, scope allow-list, stop, scoped credentials
│  ├─ scan.py, checks.py, status.py   # basic checks and score
│  ├─ page_checks.py      # libraries, mixed content, SRI, banners
│  ├─ cookies.py          # cookie flags
│  ├─ tls.py              # certificate and protocols
│  ├─ crawler.py          # bounded same-origin crawler
│  ├─ browser.py          # optional headless Chromium renderer (Playwright)
│  ├─ templates.py        # YAML detection templates
│  ├─ advanced.py         # active checks (methods, files, CORS, listing) and probe runner
│  ├─ probes.py           # context-aware XSS, differential SQL errors, open redirect
│  ├─ scoring.py          # risk score from every finding
│  ├─ baseline.py         # compare with an earlier JSON report
│  ├─ triage.py           # false positive / accepted marks, data folder
│  └─ history.py          # saved scans for the desktop app
├─ reporting/
│  ├─ exporter.py         # HTML / PDF / JSON / TXT / SARIF, raises ExportError
│  └─ sarif.py            # SARIF 2.1.0
├─ templates/             # built-in detection templates (*.yaml)
└─ gui/                   # optional PyQt6 app
   ├─ app.py              # `webaudit-gui` entry point
   ├─ main_window.py      # pages listed under Desktop app
   ├─ settings_dialog.py  # safety limits, crawl limits, template folder, authentication
   ├─ workers.py          # scan thread with stop, profiles and their notes, log bridge
   ├─ theme.py            # colours and style sheet
   └─ widgets.py          # score gauge, severity tiles and badges
tests/                    # pytest; network calls are faked
docs/                     # template guide and screenshots
```

## Development

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev,gui,pdf]"
pre-commit install

ruff check . && ruff format --check .
mypy
pytest --cov=webaudit
```

CI runs lint, type checks and tests on Ubuntu and Windows with Python 3.10 to 3.14 on every push and pull request. Dependabot keeps actions and dependencies current. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
