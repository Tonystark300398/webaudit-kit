# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [2.6.1] - 2026-12-27

### Fixed
- Desktop app: the Security score ring was cut off at the bottom and its rating overlapped
  the score on short windows or scaled displays. The ring now scales from its real size,
  shows the score with "/ 100" and a coloured rating inside, and a findings summary
  (for example "7 findings · 1 high") below. The Dashboard scrolls instead of squeezing.

## [2.6.0] - 2026-12-27

### Added
- **Technology fingerprinting.** One request to the start page names the web server,
  language, framework, CMS and JavaScript libraries (headers, cookies, meta generator,
  page markup and script URLs), with versions when exposed. jQuery, jQuery UI, Bootstrap,
  AngularJS, Lodash, Moment.js and Handlebars versions are checked against published
  vulnerabilities and reported as *Vulnerable JavaScript library* (Medium, OWASP A03).
- **WAF / CDN detection** from headers, cookies and block pages (Cloudflare, Imperva,
  Akamai, CloudFront, AWS WAF, Azure Front Door, Fastly, F5, FortiWeb, Barracuda,
  ModSecurity, Sucuri). `--waf-probe` (on in `full`) sends one inert attack-like request
  and reports whether it was blocked.
- **Content discovery** (on in `standard` and `full`): about 100 built-in paths or
  `--wordlist`, `--extensions`, `--max-words`. Soft-404 pages are learnt from two random
  paths and filtered. Backups, dumps, VCS folders, logs and admin tools are rated; open
  directory listings are reported as *Directory listing enabled*.
- **Request/response evidence** for every finding (redacted credentials, first 2 KB of the
  body), shown in the app's finding details and in HTML reports; `--no-evidence` turns it off.
- **Executive summary** in HTML, PDF and TXT reports: overall risk, one-sentence headline,
  top five issues with fixes.
- **CSV export** (`-f csv`), one row per finding.
- **Webhook notifications** (`--notify-webhook`, `--notify-on always|findings|new`) for
  Slack, Discord, Teams or any JSON endpoint.
- Desktop app: **Recon** page (technologies, known issues, WAF / CDN, discovered paths) and
  settings for recon, WAF probe, wordlist, extensions and evidence.

## [2.5.0] - 2026-12-27

### Added
- **HTTPS interception detection.** When certificate verification fails, the TLS check
  reads the certificate it was shown. If it was issued by a known inspection product
  (antivirus, corporate or ISP proxy, debugging proxy), by an issuer that looks like a
  proxy, or does not name the host at all, the scan reports *HTTPS intercepted on the
  scanning machine* (Info) instead of blaming the site, and skips protocol checks that would
  describe the interceptor.
- **API endpoints from JavaScript crawling.** With `--render-js`, same-origin XHR/fetch GET
  requests made by each page are recorded (`crawl.endpoints`) and their query parameters
  are probed first. Single-page routes (`#/login`) are kept as separate pages.
- Templates: `metrics-exposed` (Prometheus metrics); `openapi-exposed` also finds Swagger UI;
  `verbose-error-page` recognises Node.js stack traces.
- [Validation report](docs/validation.md) against OWASP Juice Shop.
- Release workflow: pushing a `v*` tag builds and checks the package, creates a GitHub
  Release with the changelog entry, and publishes to PyPI through trusted publishing once
  it is enabled ([RELEASING.md](RELEASING.md)).
- 59 tests for the active scanner (coverage of `core/advanced.py` from 22% to 93%); the mypy
  exception for that module is gone.

### Fixed
- The crawler followed redirects to other sites; with `--render-js` the browser did so even
  when `--scope` excluded them. Redirects are now resolved with plain scope-checked requests
  before a page is opened, and off-site redirects are listed in `crawl.offsite_redirects`.
- `robots.txt`, `sitemap.xml` and cross-domain policy files were reported as sensitive files.
- Sites that answer every path with the same page (single-page apps) could make missing
  files look exposed; responses matching a path that cannot exist are now ignored.
- *Information disclosure* fired on the word "error" in any page; only specific error
  signatures count now.
- Login forms handled by JavaScript were reported as *Password form submitted with GET*.
- Dangerous methods were missed when the `Allow` header had no spaces (`GET,PUT`).
- Sensitive HTML comments were never detected.
- SQLite errors from Node apps (`SQLITE_ERROR`) and Node *serve-index* directory listings
  were not recognised.

## [2.4.0] - 2026-12-27

### Added
- **Safer active scans.** POST forms are no longer submitted by default. Enable it with
  `--allow-form-submission` (asks for confirmation; `--yes` for scripts) or in the app's
  Settings, which also asks before the scan starts. Skipped form fields are reported.
- **Rate limiting.** Every request passes through one limiter (`--rate`, default 10 req/s,
  `0` = unlimited) that slows down on `429`/`503` and honours `Retry-After`.
- **Scope allow-list.** `--scope example.com --scope *.example.com --scope 10.0.0.0/24`
  blocks requests (and redirects) to any other host; the target itself must match.
- **Active probes on crawled pages.** Query parameters, links and forms on every crawled
  page are tested, not only the start page (up to 20 pages and 40 parameters).
- **Context-aware XSS.** A random marker with `" ' <` is reflected and reported only when
  the characters needed to break out of the HTML text, attribute or script context come
  back unencoded. SQL error detection is differential (an error must appear after a quote
  and not after a harmless value) and uses specific database messages. Redirect probes use
  a `.invalid` host.
- **JavaScript crawling.** `--render-js` (or the Settings checkbox) renders pages in
  headless Chromium through Playwright. Install with `pip install "webaudit-kit[browser]"`
  and `python -m playwright install chromium`.
- **Baseline comparison.** `--baseline old.json` reports new, unchanged and fixed findings;
  `--fail-on` then counts only new findings. The app marks findings that are new since the
  previous scan of the same host.
- **Risk score from every finding.** 100 minus 20 per high, 8 per medium and 3 per low
  rule, with repeats of the same rule costing a quarter. The old header score is kept as
  `basic_score`.
- **Triage.** Mark findings as false positive or accepted risk in the app (saved between
  scans, hidden from reports and the score) or pass `--triage FILE` to the CLI. JSON reports
  include a stable `fingerprint` per finding.
- **Desktop app.** Sortable Findings table with a Status column, *Show marked* filter,
  *Stop* button, a *History* page with saved scans, a note under the profile picker that
  says what the profile sends, and safety settings (rate, allowed hosts, form submission,
  JavaScript rendering). SARIF export from the app.

### Changed
- The Quick, Standard and Full profiles keep their checks, but Full no longer posts forms
  unless enabled. Documentation describes exactly what each profile sends.

## [2.3.0] - 2026-12-27

### Added
- **OWASP Top 10:2025 mapping.** Every finding has an `owasp` category (A01-A10). Reports
  (HTML, PDF, TXT, JSON) include a per-category summary, SARIF rules get `OWASP-Axx:2025`
  tags and a help link, the CLI prints the breakdown, and the app has an *OWASP Top 10* page
  plus an OWASP column and filter on *Findings*. `webaudit owasp` explains each category's
  coverage and limits.
- **Start-page checks** (`core/page_checks.py`, on in every profile): known-vulnerable or
  end-of-life JavaScript libraries and CMS version disclosure (A03), mixed content (A04),
  third-party resources without Subresource Integrity (A08), `X-Powered-By` and missing
  `Referrer-Policy` (A02), HTTP Basic authentication over plain HTTP (A07).
- **Crawl checks**: login forms submitted with GET and secrets in URLs (A06), session IDs in
  URLs (A07).
- Template `verbose-error-page` for stack traces and debug pages (A10). Templates accept an
  optional `owasp` key; all built-in templates have one.

### Changed
- CI uses `actions/checkout@v7`, `actions/setup-python@v7` and `actions/upload-artifact@v7`
  (Node 24), tests Python 3.10-3.14, and checks out without persisting credentials.
- Dependabot keeps GitHub Actions and pip dependencies up to date.

## [2.2.0] - 2026-12-27

### Added
- **Crawler**: bounded, same-origin, breadth-first, honours robots.txt; `--crawl`, `--depth`,
  `--max-pages`, `--delay`, `--ignore-robots`. Records forms and flags password forms over
  HTTP and POST forms without an anti-CSRF token. New *Site map* page in the app.
- **Authenticated scanning**: `-H/--header` and `-b/--cookie`, and an Authentication section in
  the app's *Scan settings*. Credentials go only to the target host; cookies are pinned so the
  site cannot overwrite them, and custom headers are dropped on redirects that leave the target.
- **Cookie checks** (Secure, HttpOnly, SameSite) and **TLS checks** (trust, expiry, protocol,
  cipher, TLS 1.0/1.1 support). New *TLS & cookies* page in the app.
- **Detection templates**: YAML format documented in `docs/templates.md`, nine built-in
  templates, `-t/--template-dir`, `webaudit templates list|validate`.
- **SARIF 2.1.0** output (`-f sarif`) and `--fail-on` for CI pipelines.
- Scan profiles `quick`, `standard` and `full` (`-p`), shared by the CLI and the app, and
  `webaudit.core.runner.run_scan()` for library use.

### Changed
- All checks send requests through `webaudit.core.http`, which adds the scoped credentials.
- Findings carry a stable `rule_id`.
- PyYAML is now a dependency.

## [2.1.0] - 2026-12-26

### Changed
- **English only.** Every message, finding, log line, CLI string and report is now in English.
- **Redesigned desktop app**: dark theme, a top bar with target, scan profile, *Start scan* and
  *Export report*, and a sidebar with four pages: *Dashboard* (score gauge, target details,
  findings by severity, top findings), *Findings* (severity badges, text and severity filter,
  detail pane), *Headers* and *Activity log* (live scanner log).
- The app asks you to confirm you are authorised to test a target before its first scan.
- Reports (HTML, PDF, TXT, JSON) are rebuilt around a ranked findings list with severity,
  location, description, recommendation and evidence.
- The advanced scanner logs through `logging` without decorative characters.

### Added
- `webaudit.core.findings`: one `Finding` model (High / Medium / Low / Info) shared by the GUI,
  CLI and reports, with `collect_findings()` and `severity_counts()`.
- GitHub Actions CI: lint (ruff, mypy), tests on Ubuntu and Windows with Python 3.10 to 3.13,
  and a wheel build.

### Removed
- `gui/themes.py` and `gui/components/`, replaced by `gui/theme.py` and `gui/widgets.py`.

## [2.0.1] - 2026-12-26

### Fixed
- The desktop app crashed on start on recent Windows 11 builds (access violation in VCRUNTIME140 while Qt 5.15.2 initialised its GUI module, surfacing as "Could not find the Qt platform plugin windows"). The GUI now uses **PyQt6**; the `[gui]` extra installs `PyQt6>=6.7`.

## [2.0.0] - 2026-12-26

### Changed
- Project renamed from `website-scanner` to **webaudit-kit**; the Python package is `webaudit`.
- `src/` layout with `pyproject.toml`; installable with `pip install -e .`.
- Scan logic (`webaudit.core`) no longer depends on Qt; the GUI is an optional extra (`[gui]`), PDF export too (`[pdf]`).
- `CommonScanner` is now `webaudit.core.advanced.AdvancedScanner` and logs instead of printing.
- `ReportExporter` raises `ExportError` instead of showing Qt message boxes.
- Requests identify themselves with a `webaudit-kit/<version>` User-Agent.

### Added
- `webaudit` command-line tool (`webaudit scan <target>`, `webaudit gui`).
- MIT license, ruff, mypy, pre-commit, EditorConfig, contributing and security notes.

### Fixed
- A missing `Server` header was reported as a disclosed server version ("Không xác định").
- The export success dialog offered an "open folder" action that could never be triggered.

## [1.1.0] - 2026-12-26
- Cleanup: removed the duplicate GUI, renamed modules, fixed advanced scan and export crashes, added tests.
