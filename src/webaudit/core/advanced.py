"""Active checks: common misconfigurations, reflected XSS, SQL error disclosure,
open redirect and directory listing.

These send crafted requests. POST forms are submitted only when the scanner is
created with ``allow_forms=True``. Use only against sites you own or are
authorised to test.
"""

from __future__ import annotations

import logging
import re
import time
import urllib.parse
from typing import Any

import requests
from bs4 import BeautifulSoup, Comment

from webaudit.core import http, probes

log = logging.getLogger(__name__)


class AdvancedScanner:
    """Runs the advanced checks against one target and collects the findings in ``results``."""

    def __init__(
        self,
        target_url: str,
        timeout: int = 10,
        allow_forms: bool = False,
        pages: list[str] | None = None,
        max_pages: int = 20,
        max_points: int = 40,
        endpoints: list[str] | None = None,
    ):
        """
        Create a scanner.

        Args:
            target_url: URL of the site to check
            timeout: request timeout in seconds
        """
        self.target_url = target_url.rstrip("/")
        self.start_url = target_url
        self.timeout = timeout
        self.allow_forms = allow_forms
        self.extra_pages = list(pages or [])
        self.max_pages = max_pages
        self.max_points = max_points
        self.endpoints = list(endpoints or [])
        self._not_found: tuple[int, str] | None = None
        self._page_cache: list[tuple[str, str]] | None = None
        self._points: list[probes.InjectionPoint] | None = None
        self.skipped_post: set[tuple[str, str]] = set()
        self.session = http.new_session()
        self.session.headers.update(
            {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate",
            }
        )
        self.results: dict[str, Any] = {
            "url": target_url,
            "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "basic_checks": {},
            "xss_vulnerabilities": [],
            "open_redirects": [],
            "directory_listing": [],
            "common_vulns": [],
            "warnings": [],
            "recommendations": [],
        }

    def scan_all(self) -> dict:
        """
        Run every advanced check.

        Returns:
            dict: the collected results
        """
        log.info("advanced scan started: %s", self.target_url)
        log.info("-" * 60)

        # 1. Common misconfigurations
        log.info("[1/5] common vulnerabilities")
        self.common_vulnerabilities_scan()

        # 2. Reflected XSS
        log.info("[2/5] reflected XSS")
        self.basic_xss_scan()

        # 3. Open redirect
        log.info("[3/5] open redirect")
        self.open_redirect_scan()

        # 4. Directory listing
        log.info("[4/5] directory listing")
        self.directory_listing_scan()

        # 5. Basic configuration
        log.info("[5/5] basic configuration")
        self.basic_configuration_checks()

        log.info(f"\n{'=' * 60}")
        log.info("advanced scan finished: %s", self.target_url)
        log.info("=" * 60)

        # Log a summary
        self.print_detailed_report()

        return self.results

    def common_vulnerabilities_scan(self):
        """Check for common vulnerabilities and misconfigurations."""
        log.info("checking common vulnerabilities")

        try:
            # 1. Dangerous HTTP methods
            log.info("checking HTTP methods")
            self.check_dangerous_methods()

            # 2. Sensitive files
            log.info("checking sensitive files")
            self.check_sensitive_files()

            # 3. Information leakage
            log.info("checking information leakage")
            self.check_information_leakage()

            # 4. SQL error signatures
            log.info("checking SQL error signatures")
            self.basic_sql_injection_check()

            # 5. CORS configuration
            log.info("checking CORS configuration")
            self.check_cors_configuration()

        except Exception as e:
            self.results["warnings"].append(f"Common vulnerability checks failed: {e!s}")

    def check_dangerous_methods(self):
        """Report HTTP methods that should normally be disabled."""
        dangerous_methods = ["PUT", "DELETE", "TRACE", "OPTIONS", "PATCH"]
        enabled_methods: list[str] = []
        allowed_methods: list[str] = []

        try:
            response = self.session.options(self.target_url, timeout=self.timeout)
            if "Allow" in response.headers:
                # "GET, POST", "GET,POST" and "get, post" are all valid.
                allowed_methods = [
                    m.strip().upper() for m in response.headers["Allow"].split(",") if m.strip()
                ]
                enabled_methods = [m for m in dangerous_methods if m in allowed_methods]

            if enabled_methods:
                self.results["common_vulns"].append(
                    {
                        "type": "DANGEROUS_HTTP_METHODS",
                        "severity": "MEDIUM",
                        "description": f"Potentially dangerous HTTP methods are enabled: {', '.join(enabled_methods)}",
                        "details": {
                            "methods_found": enabled_methods,
                            "full_allowed_methods": allowed_methods,
                        },
                        "risk": "An attacker may use these methods to modify or delete resources.",
                        "recommendation": "Disable HTTP methods the application does not need in the web server configuration.",
                    }
                )
                log.warning("dangerous HTTP methods enabled: %s", ", ".join(enabled_methods))
            else:
                log.info("no dangerous HTTP methods")

        except Exception as e:
            log.info("could not check HTTP methods: %s", e)

    def check_sensitive_files(self):
        """Look for configuration, backup and VCS files that are publicly reachable."""
        sensitive_files = [
            ".env",
            ".git/config",
            ".htaccess",
            "web.config",
            "phpinfo.php",
            "test.php",
            "info.php",
            ".DS_Store",
            "backup.zip",
            "database.sql",
            "dump.sql",
            "config.php",
            "settings.php",
            "wp-config.php",
        ]

        found_files = []
        log.info("probing %d sensitive paths", len(sensitive_files))

        for file in sensitive_files:
            test_url = f"{self.target_url}/{file}"
            try:
                response = self.session.get(test_url, timeout=self.timeout, allow_redirects=False)
                # 200, not the site's catch-all page and not a soft-404 page
                if (
                    response.status_code == 200
                    and not self.looks_like_not_found(response.text)
                    and not self.is_error_page(response.text)
                ):
                    found_files.append(file)
                    log.warning("sensitive file reachable: %s", file)
            except requests.exceptions.RequestException:
                continue

        if found_files:
            self.results["common_vulns"].append(
                {
                    "type": "SENSITIVE_FILES_EXPOSED",
                    "severity": "HIGH",
                    "description": f"{len(found_files)} sensitive file(s) are publicly reachable",
                    "details": {"files_found": found_files, "total_scanned": len(sensitive_files)},
                    "risk": "Attackers may read configuration, source code or database backups.",
                    "recommendation": "Block access to configuration, backup and VCS files in the web server configuration.",
                }
            )
            log.warning("%d sensitive file(s) found", len(found_files))
        else:
            log.info("no sensitive files found")

    def check_information_leakage(self):
        """Look for version banners, debug comments and error messages."""
        log.info("checking information leakage")

        try:
            response = self.session.get(self.target_url, timeout=self.timeout)

            # Response headers
            headers = response.headers
            info_leaks = []

            # 1. Server header with a version number
            if "Server" in headers:
                server_info = headers["Server"]
                self.results["basic_checks"]["server_info"] = server_info

                # Flag it when a version number is shown
                version_match = re.search(r"(\d+\.\d+(\.\d+)?)", server_info)
                if version_match:
                    info_leaks.append(f"Server version: {server_info}")
                    log.warning("server version disclosed: %s", server_info)

            # 2. X-Powered-By header
            if "X-Powered-By" in headers:
                info_leaks.append(f"X-Powered-By: {headers['X-Powered-By']}")
                log.warning("technology disclosed: %s", headers["X-Powered-By"])

            # 3. HTML body
            soup = BeautifulSoup(response.text, "html.parser")

            # Comments that look sensitive
            # BeautifulSoup strips "<!--" from comment text, so match on the node type.
            comments = soup.find_all(string=lambda text: isinstance(text, Comment))
            sensitive_patterns = [
                r"database",
                r"password",
                r"secret",
                r"key",
                r"localhost",
                r"127\.0\.0\.1",
                r"debug",
                r"version",
                r"admin",
                r"backup",
            ]

            sensitive_comments = []
            for comment in comments:
                for pattern in sensitive_patterns:
                    if re.search(pattern, comment, re.IGNORECASE):
                        sensitive_comments.append(str(comment).strip()[:100])
                        break

            if sensitive_comments:
                info_leaks.append(f"Sensitive comments found: {len(sensitive_comments)}")
                log.warning("sensitive-looking HTML comment found")

            # 4. Error messages
            # Specific signatures only: words like "error" appear in every app's JavaScript.
            error_patterns = {
                "PHP warning": r"<b>(?:warning|notice|fatal error)</b>:\s",
                "stack trace": r"(?:traceback \(most recent call last\)|\n\s+at [\w$.<>]+ \(|stack trace:)",
                "SQL error": r"(?:sql syntax|sqlstate\[|ora-\d{5}|sqlite_error|odbc driver)",
                "debug page": r"(?:werkzeug debugger|debug = true|whoops, looks like something went wrong)",
            }

            error_messages = [
                name
                for name, pattern in error_patterns.items()
                if re.search(pattern, response.text, re.IGNORECASE)
            ]

            if error_messages:
                info_leaks.append(f"Error messages: {', '.join(error_messages[:3])}")
                log.warning("error messages found: %s", ", ".join(error_messages[:3]))

            if info_leaks:
                self.results["common_vulns"].append(
                    {
                        "type": "INFORMATION_LEAKAGE",
                        "severity": "LOW",
                        "description": f"{len(info_leaks)} information disclosure issue(s) found",
                        "details": {
                            "leaks_found": info_leaks,
                            "sensitive_comments": sensitive_comments[:3]
                            if sensitive_comments
                            else [],
                            "error_messages": error_messages,
                        },
                        "risk": "Disclosed details help attackers fingerprint the stack and find known weaknesses.",
                        "recommendation": "Hide version banners, remove debug comments and use generic error pages.",
                    }
                )
            else:
                log.info("no significant information leakage")

        except Exception as e:
            log.info("information leakage check failed: %s", e)

    def _pages(self) -> list[tuple[str, str]]:
        """The start page and crawled pages (same origin), fetched once."""
        if self._page_cache is None:
            urls: list[str] = []
            for url in [self.start_url, *self.extra_pages]:
                if url not in urls:
                    urls.append(url)
            pages: list[tuple[str, str]] = []
            for url in urls[: self.max_pages]:
                try:
                    response = self.session.get(url, timeout=self.timeout)
                except http.RequestCancelled:
                    raise
                except requests.RequestException as exc:
                    log.debug("could not fetch %s: %s", url, exc)
                    continue
                if "html" in response.headers.get("Content-Type", "text/html").lower():
                    pages.append((response.url or url, response.text))
            self._page_cache = pages
        return self._page_cache

    def injection_points(self) -> list[probes.InjectionPoint]:
        if self._points is None:
            # API calls seen while rendering come first: in single-page apps they are
            # where the parameters are.
            api = [(url, "") for url in self.endpoints[: self.max_pages]]
            self._points = probes.collect_points([*api, *self._pages()])[: self.max_points]
            log.info("%d injection point(s) on %d page(s)", len(self._points), len(self._pages()))
        return self._points

    def _run_probe(self, probe: Any) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for point in self.injection_points():
            if point.method == "POST" and not self.allow_forms:
                self.skipped_post.add((point.url, point.param))
                continue
            try:
                hit = probe(self.session, point, self.timeout)
            except http.RequestCancelled:
                raise
            except requests.RequestException as exc:
                log.debug("probe failed on %s %s: %s", point.url, point.param, exc)
                continue
            if hit:
                hits.append(hit)
        self._note_skipped_forms()
        return hits

    def _note_skipped_forms(self) -> None:
        if not self.skipped_post:
            return
        note = (
            f"{len(self.skipped_post)} POST form field(s) were not tested because form "
            "submission is off (use --allow-form-submission on a test system)."
        )
        self.results["warnings"] = [
            w for w in self.results["warnings"] if "POST form field(s) were not tested" not in w
        ] + [note]

    def basic_sql_injection_check(self):
        """Send a quote to each parameter and compare database errors with a harmless value."""
        log.info("checking SQL error disclosure")
        hits = self._run_probe(probes.probe_sql)
        if hits:
            self.results["common_vulns"].append(
                {
                    "type": "POTENTIAL_SQL_INJECTION",
                    "severity": "HIGH",
                    "description": f"{len(hits)} parameter(s) return a database error after a quote",
                    "details": {
                        "points": [f"{h['method']} {h['url']} [{h['parameter']}]" for h in hits],
                        "signatures": sorted({sig for h in hits for sig in h["signatures"]}),
                    },
                    "risk": "Database errors after a quote usually mean input reaches SQL unescaped.",
                    "recommendation": "Use parameterised queries and hide database errors from users.",
                    "location": hits[0]["url"],
                }
            )
            log.warning("%d parameter(s) with SQL error disclosure", len(hits))
        else:
            log.info("no SQL error disclosure")

    def check_cors_configuration(self):
        """Check whether CORS allows any origin or reflects the request origin."""
        log.info("checking CORS headers")

        try:
            # Send a request with a foreign Origin header
            headers = {"Origin": "https://evil.com"}
            response = self.session.get(self.target_url, headers=headers, timeout=self.timeout)

            # Inspect the CORS response headers
            if "Access-Control-Allow-Origin" in response.headers:
                acao = response.headers["Access-Control-Allow-Origin"]

                if acao == "*":
                    self.results["common_vulns"].append(
                        {
                            "type": "CORS_MISCONFIGURATION",
                            "severity": "MEDIUM",
                            "description": "CORS allows any origin (Access-Control-Allow-Origin: *)",
                            "details": {"header_value": acao, "test_origin": "https://evil.com"},
                            "risk": "Any website can read responses from this origin in a visitor's browser.",
                            "recommendation": "Restrict Access-Control-Allow-Origin to an explicit list of trusted origins.",
                        }
                    )
                    log.warning("CORS allows any origin")
                elif "evil.com" in acao or acao == "https://evil.com":
                    self.results["common_vulns"].append(
                        {
                            "type": "CORS_MISCONFIGURATION",
                            "severity": "HIGH",
                            "description": "CORS reflects the request Origin header",
                            "details": {"header_value": acao, "test_origin": "https://evil.com"},
                            "risk": "A malicious site can make authenticated cross-origin requests on behalf of visitors.",
                            "recommendation": "Do not echo the Origin header; validate it against an allow-list.",
                        }
                    )
                    log.warning("CORS reflects origin: %s", acao)
                else:
                    log.info("CORS configuration looks fine")
            else:
                log.info("no CORS header")

        except Exception as e:
            log.info("CORS check failed: %s", e)

    def basic_xss_scan(self):
        """Reflect a random marker with " ' < and report it only where the context is breakable."""
        log.info("checking reflected XSS")
        hits = self._run_probe(probes.probe_xss)
        self.results["xss_vulnerabilities"] = hits
        if hits:
            log.warning("%d reflected XSS point(s)", len(hits))
        else:
            log.info("no reflected XSS")

    def open_redirect_scan(self):
        """Point redirect-like parameters at a .invalid host and read the Location header."""
        log.info("checking open redirect")
        hits = self._run_probe(probes.probe_redirect)
        self.results["open_redirects"] = hits
        if hits:
            log.warning("%d open redirect(s)", len(hits))
        else:
            log.info("no open redirect")

    def directory_listing_scan(self):
        """Check common directories for auto-generated index pages."""
        common_directories = [
            "",
            "admin",
            "administrator",
            "backup",
            "backups",
            "data",
            "database",
            "db",
            "docs",
            "documents",
            "files",
            "images",
            "img",
            "js",
            "css",
            "uploads",
            "downloads",
            "temp",
            "tmp",
            "logs",
            "config",
            "configuration",
            "wp-admin",
            "wp-content",
            "wp-includes",
            "phpmyadmin",
            "mysql",
            "sql",
            "cgi-bin",
            "ftp",
            "public",
            "static",
            "assets",
        ]

        log.info("checking directory listing")

        found_listings = []

        for i, directory in enumerate(common_directories):
            test_url = f"{self.target_url}/{directory}" if directory else self.target_url

            if i % 10 == 0:
                log.debug("testing directory %d/%d", i + 1, len(common_directories))

            try:
                response = self.session.get(test_url, timeout=self.timeout)

                # Typical directory index markers
                indicators = [
                    "<title>Index of /",
                    "<h1>Index of /",
                    "Directory listing for /",
                    "[To Parent Directory]",
                    "Parent Directory</a>",
                    '<img src="/icons/folder.gif"',
                    "Last modified</th>",
                    "Size</th>",
                    "<title>listing directory /",  # Node serve-index
                ]

                for indicator in indicators:
                    if indicator in response.text:
                        found_listings.append(
                            {
                                "directory": directory if directory else "/",
                                "url": test_url,
                                "evidence": indicator,
                                "response_code": response.status_code,
                            }
                        )
                        log.warning("directory listing: %s", test_url)
                        break

            except Exception as exc:
                log.debug("probe failed: %s", exc)
                continue

        if found_listings:
            self.results["directory_listing"] = found_listings
            log.warning("%d directory listing(s)", len(found_listings))
        else:
            log.info("no directory listing")

    def basic_configuration_checks(self):
        """Record response time, status, HTTPS use and missing security headers."""
        log.info("checking basic configuration")

        try:
            response = self.session.get(self.target_url, timeout=self.timeout)

            log.info("response time: %.2fs", response.elapsed.total_seconds())
            log.info("HTTP status: %s", response.status_code)

            # 1. HTTPS
            is_https = self.target_url.startswith("https://")
            self.results["basic_checks"]["https"] = is_https

            if not is_https:
                self.results["recommendations"].append(
                    "Serve the site over HTTPS to protect data in transit."
                )
                log.warning("site is served over HTTP, not HTTPS")
            else:
                log.info("site uses HTTPS")

            # 2. Security headers
            headers = response.headers

            security_headers = {
                "Strict-Transport-Security": {"present": False, "value": ""},
                "X-Frame-Options": {"present": False, "value": ""},
                "X-Content-Type-Options": {"present": False, "value": ""},
                "Content-Security-Policy": {"present": False, "value": ""},
                "X-XSS-Protection": {"present": False, "value": ""},
                "Referrer-Policy": {"present": False, "value": ""},
            }

            missing_headers = []
            for header in security_headers:
                if header in headers:
                    security_headers[header]["present"] = True
                    security_headers[header]["value"] = headers[header]
                else:
                    missing_headers.append(header)

            self.results["basic_checks"]["security_headers"] = security_headers

            if missing_headers:
                log.warning("missing security headers: %s", ", ".join(missing_headers[:3]))
                self.results["recommendations"].append(
                    f"Add security headers: {', '.join(missing_headers[:3])}"
                )
            else:
                log.info("all checked security headers are set")

            # 3. Server software
            if "Server" in headers:
                self.results["basic_checks"]["server"] = headers["Server"]
                log.info("server: %s", headers["Server"])

            # 4. Response code
            self.results["basic_checks"]["http_status"] = response.status_code

            # 5. Response time
            self.results["basic_checks"]["response_time"] = response.elapsed.total_seconds()

            log.info("basic configuration check done")

        except Exception as e:
            log.info("basic configuration check failed: %s", e)
            self.results["warnings"].append(f"Basic configuration check failed: {e!s}")

    def _make_absolute_url(self, url: str) -> str:
        """Turn a relative URL into an absolute one."""
        if not url:
            return self.target_url

        if url.startswith("http://") or url.startswith("https://"):
            return url
        elif url.startswith("/"):
            # Base URL
            parsed = urllib.parse.urlparse(self.target_url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            return base_url + url
        else:
            return f"{self.target_url}/{url}"

    def looks_like_not_found(self, content: str) -> bool:
        """True if ``content`` is what the site returns for a path that cannot exist.

        Single-page apps and some CMSs answer every unknown path with 200 and the same
        page, which would otherwise look like an exposed file.
        """
        if self._not_found is None:
            probe = f"{self.target_url}/webaudit-missing-{int(time.time())}.txt"
            try:
                response = self.session.get(probe, timeout=self.timeout, allow_redirects=False)
                self._not_found = (response.status_code, response.text)
            except http.RequestCancelled:
                raise
            except requests.RequestException:
                self._not_found = (0, "")
        status, body = self._not_found
        if status != 200 or not body:
            return False
        if content == body:
            return True
        shorter, longer = sorted((len(content), len(body)))
        return longer > 0 and shorter / longer > 0.9 and content[:200] == body[:200]

    def is_error_page(self, content: str) -> bool:
        """Return True if the body looks like a (soft) 404 page."""
        error_indicators = [
            "404",
            "not found",
            "page not found",
            "error",
            "sorry",
            "oops",
            "the page cannot be found",
            "the requested url was not found",
        ]

        content_lower = content.lower()
        return any(indicator in content_lower for indicator in error_indicators)

    def print_detailed_report(self):
        """Log a summary of the findings."""
        log.info("\n" + "=" * 80)
        log.info("advanced scan summary")
        log.info("=" * 80)

        total_vulns = (
            len(self.results["common_vulns"])
            + len(self.results["xss_vulnerabilities"])
            + len(self.results["open_redirects"])
        )

        # Count by severity
        severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}

        for vuln in self.results["common_vulns"]:
            severity_counts[vuln["severity"]] += 1

        log.info("overview")
        log.info("url: %s", self.results["url"])
        log.info("scan time: %s", self.results["scan_time"])
        log.info(
            f"issues: {total_vulns} (high {severity_counts['HIGH']}, medium {severity_counts['MEDIUM']}, low {severity_counts['LOW']})"
        )
        log.info("xss: %d", len(self.results["xss_vulnerabilities"]))
        log.info("open redirect: %d", len(self.results["open_redirects"]))
        log.info("directory listing: %d", len(self.results["directory_listing"]))

        # Common issues
        if self.results["common_vulns"]:
            log.info("common issues:")
            log.info("-" * 80)

            for i, vuln in enumerate(self.results["common_vulns"], 1):
                log.info(f"\n{i}. [{vuln['severity']}] {vuln['type']}")
                log.info("  %s", vuln["description"])
                log.info("  risk: %s", vuln.get("risk", "unknown"))
                log.info("  fix: %s", vuln["recommendation"])

                # Extra details
                if "details" in vuln:
                    details = vuln["details"]
                    if isinstance(details, dict):
                        for key, value in details.items():
                            if isinstance(value, list):
                                if value:
                                    log.info("  %s: %s", key, ", ".join(map(str, value[:3])))
                                    if len(value) > 3:
                                        log.info("  ... and %d more", len(value) - 3)
                            else:
                                log.info("  %s: %s", key, value)

        # XSS
        if self.results["xss_vulnerabilities"]:
            log.info("reflected XSS:")
            log.info("-" * 80)

            for i, xss in enumerate(self.results["xss_vulnerabilities"][:5], 1):
                log.info(f"\n{i}. [HIGH] XSS Reflected")
                log.info("  url: %s", xss["url"])
                log.info("  parameter: %s", xss["parameter"])
                log.info("  payload: %s", xss["payload"][:50])
                log.info("  fix: validate input and encode output")

        # Open redirect
        if self.results["open_redirects"]:
            log.info("open redirects:")
            log.info("-" * 80)

            for i, redirect in enumerate(self.results["open_redirects"][:3], 1):
                log.info(f"\n{i}. [MEDIUM] Open Redirect")
                log.info("  url: %s", redirect["url"])
                log.info("  parameter: %s", redirect["parameter"])
                log.info("  payload: %s", redirect["payload"])
                log.info("  redirects to: %s", redirect["redirect_location"][:80])
                log.info("  fix: validate redirect targets against an allow-list of internal URLs")

        # Directory listing
        if self.results["directory_listing"]:
            log.info("directory listings:")
            log.info("-" * 80)

            for i, listing in enumerate(self.results["directory_listing"][:5], 1):
                log.info(f"\n{i}. [LOW] Directory Listing")
                log.info("  directory: %s", listing["directory"])
                log.info("  url: %s", listing["url"])
                log.info("  fix: disable directory listing in the web server configuration")

        # In warnings
        if self.results["warnings"]:
            log.info("warnings:")
            log.info("-" * 80)

            unique_warnings = list(set(self.results["warnings"]))
            for warning in unique_warnings[:10]:
                log.info("  %s", warning)

        # In recommendations
        if self.results["recommendations"]:
            log.info("recommendations:")
            log.info("-" * 80)

            unique_recs = list(set(self.results["recommendations"]))
            for rec in unique_recs:
                log.info("  %s", rec)

        log.info("\n" + "=" * 80)
        log.info("end of summary")
        log.info("=" * 80)
