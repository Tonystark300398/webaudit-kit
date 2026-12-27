# Validation against OWASP Juice Shop

webaudit-kit was run against [OWASP Juice Shop](https://github.com/juice-shop/juice-shop)
20.5.0, a deliberately vulnerable single-page app, to measure what it finds, what it
misses and what it reports wrongly. Juice Shop ran on the scanning machine and listened
on `127.0.0.1:3000` only.

Date: 2026-12-27. Package: `juice-shop-20.5.0_node24_win32_x64.zip` from the official
release (MD5 checked against the published `.md5` file).

## Commands

```bash
webaudit scan http://127.0.0.1:3000/ -p standard --no-tls --scope 127.0.0.1 --rate 25 --max-pages 40
webaudit scan http://127.0.0.1:3000/ -p standard --render-js --no-tls --scope 127.0.0.1 --rate 25 --max-pages 40
webaudit scan http://127.0.0.1:3000/ -p full --render-js --allow-form-submission -y --no-tls --scope 127.0.0.1 --rate 25 --max-pages 40
```

| Run | Pages | API endpoints seen | Requests | Time |
|---|---|---|---|---|
| standard | 1 | 0 | 51 | 3 s |
| standard + `--render-js` | 8 | 10 | 67 | 7 s |
| full + `--render-js` + forms | 8 | 10 | 150 | 10 s |

## Results of the full run (2.5.0)

Known Juice Shop weaknesses that a black-box scanner can see from outside:

| Weakness | Found | Finding |
|---|---|---|
| SQL injection in product search (`/rest/products/search?q=`) | Yes | A05 Possible SQL injection (API call seen while rendering) |
| Directory listing with confidential files (`/ftp`) | Yes | A02 Directory listing enabled |
| Prometheus metrics public (`/metrics`) | Yes | A02 Monitoring metrics published |
| Swagger UI public (`/api-docs/`) | Yes | A02 API description published |
| Stack traces on errors | Yes | A10 Stack trace or debug page on error |
| `Access-Control-Allow-Origin: *` | Yes | A01 CORS misconfiguration |
| Missing CSP / HSTS / Referrer-Policy | Yes | A02 / A04 header findings |
| Login over plain HTTP (local test setup) | Yes | A04 Password form served or submitted over HTTP |
| Open redirect allow-list bypass (`/redirect?to=`) | No | Only allow-listed targets redirect; the probe's `.invalid` host is refused, correctly |
| DOM-based XSS (`#/search?q=`) | No | Needs DOM taint analysis in the browser |
| SQL injection in login (JSON `POST /rest/user/login`) | No | Probes test HTML forms and query strings, not JSON bodies |
| Broken access control, business logic, weak crypto | No | Not testable without accounts and app knowledge |

## Problems the run exposed, fixed in 2.5.0

| Problem | Type | Fix |
|---|---|---|
| `robots.txt` reported as a *sensitive file* (High) | False positive | `robots.txt`, `sitemap.xml`, `crossdomain.xml` removed from the list |
| Unknown paths answered with the app shell (200) could be reported as exposed files | False positive risk | Each scan first requests a path that cannot exist and ignores responses that match it |
| "Error messages: error" reported because JavaScript contains the word *error* | False positive | Only specific signatures (PHP warnings, stack traces, SQL errors, debug pages) |
| JavaScript-handled login forms reported as *Password form submitted with GET* | False positive | Forms with neither `method` nor `action` are treated as submitted by JavaScript |
| The browser followed a redirect to github.com although `--scope 127.0.0.1` was set | Scope leak | Redirects are resolved with plain, scope-checked requests before a page is opened in the browser; off-site redirects are recorded, not followed |
| Single-page routes (`#/login`) collapsed into one page | Missed pages | `#/...` routes are kept as pages with `--render-js` |
| API calls made by the page were invisible | Missed SQL injection | Same-origin XHR/fetch GET requests are recorded and probed |
| SQLite error text from Node (`SQLITE_ERROR`) not recognised | Missed SQL injection | Signature added |
| `/ftp` listing (Node *serve-index*) not recognised | Missed | Directory and signature added |
| `/metrics`, `/api-docs/`, Node stack traces | Missed | New and extended templates |

Two defects were also found by the new unit tests rather than by Juice Shop: an `Allow`
header written without spaces (`GET,PUT`) hid dangerous methods, and sensitive HTML
comments were never detected because BeautifulSoup removes `<!--` from comment text.

## What this does and does not show

- One application is a small sample: these numbers are not a detection rate.
- No comparison with another scanner was made in this run.
- The `full` profile with form submission was used only because the target is a local,
  disposable test app.

## 2.6.0 re-run: recon, content discovery and evidence

Same Juice Shop 20.5.0 build, localhost only, `--scope 127.0.0.1 --rate 25 --no-tls`, no browser rendering.

| Run | Requests | Score | New in this version |
|---|---|---|---|
| `-p standard` | 160 | 45 | Angular detected; content discovery found `/ftp/` (listing), `/metrics`, `/api-docs/`, `/.well-known/security.txt` out of 106 paths; Juice Shop answers 200 for unknown paths and those were filtered |
| `-p full` | 214 | 37 | WAF test request answered normally (no WAF), reported as Info |

Every finding in both runs carried its request and response as evidence.

What this run changed in the code: Angular apps are recognised by their `<app-root>` element; `ftp/`, `pub/`, `metrics`, `api-docs/`, `export/` and `dump/` joined the built-in wordlist; open directory listings found by discovery are reported as *Directory listing enabled* (Medium) instead of a generic hit.

Not detected: library versions (Juice Shop bundles its JavaScript without version numbers in file names).
