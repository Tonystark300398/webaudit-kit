"""Advanced, non-destructive checks: common misconfigurations, reflected XSS,
open redirect, directory listing and basic configuration.

Use only against sites you own or are authorised to test.
"""

from __future__ import annotations

import logging
import re
import time
import urllib.parse
from typing import Any

import requests
from bs4 import BeautifulSoup

from webaudit.core.http import USER_AGENT

log = logging.getLogger(__name__)


class AdvancedScanner:
    """Runs the advanced checks against one target and collects the findings in ``results``."""

    def __init__(self, target_url: str, timeout: int = 10):
        """
        Create a scanner.

        Args:
            target_url: URL of the site to check
            timeout: request timeout in seconds
        """
        self.target_url = target_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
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
        enabled_methods = []

        try:
            response = self.session.options(self.target_url, timeout=self.timeout)
            if "Allow" in response.headers:
                allowed_methods = response.headers["Allow"].split(", ")
                for method in dangerous_methods:
                    if method in allowed_methods:
                        enabled_methods.append(method)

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
            "robots.txt",
            "sitemap.xml",
            "crossdomain.xml",
            "clientaccesspolicy.xml",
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
                # 200 and not a soft-404 page
                if response.status_code == 200 and not self.is_error_page(response.text):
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
            comments = soup.find_all(string=lambda text: isinstance(text, str) and "<!--" in text)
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
                        sensitive_comments.append(comment[:100] + "...")
                        break

            if sensitive_comments:
                info_leaks.append(f"Sensitive comments found: {len(sensitive_comments)}")
                log.warning("sensitive-looking HTML comment found")

            # 4. Error messages
            error_patterns = [
                r"error",
                r"warning",
                r"notice",
                r"stack trace",
                r"mysql",
                r"sql",
                r"odbc",
                r"database",
                r"syntax error",
                r"undefined",
            ]

            error_messages = []
            for pattern in error_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    error_messages.append(pattern)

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

    def basic_sql_injection_check(self):
        """Submit forms with quote payloads and look for database error signatures."""
        test_payloads = [
            "'",
            "''",
            "' OR '1'='1",
            "' OR '1'='1' --",
            '" OR "1"="1',
            "' UNION SELECT NULL--",
            "1 AND 1=1",
            "1 AND 1=2",
        ]

        log.info("checking forms for SQL error signatures")

        # Forms on the page
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, "html.parser")
            forms = soup.find_all("form")

            vulnerable_forms = []

            for form in forms:
                action = form.get("action", "")
                method = form.get("method", "get").lower()

                # All input fields
                inputs = form.find_all("input")
                params = {}

                for inp in inputs:
                    name = inp.get("name")
                    if name and inp.get("type") not in ["submit", "button"]:
                        params[name] = "test"

                if not params:
                    continue

                # Try each payload
                for payload in test_payloads:
                    test_params = params.copy()
                    for key in test_params:
                        test_params[key] = payload

                    try:
                        if method == "post":
                            test_response = self.session.post(
                                self._make_absolute_url(action),
                                data=test_params,
                                timeout=self.timeout,
                            )
                        else:
                            test_response = self.session.get(
                                self._make_absolute_url(action),
                                params=test_params,
                                timeout=self.timeout,
                            )

                        # Look for SQL error signatures in the response
                        sql_errors = [
                            r"sql",
                            r"mysql",
                            r"database",
                            r"syntax",
                            r"you have an error",
                            r"unclosed quotation",
                            r"odbc",
                            r"ora-",
                            r"postgresql",
                        ]

                        response_text = test_response.text.lower()
                        for error in sql_errors:
                            if re.search(error, response_text, re.IGNORECASE):
                                vulnerable_forms.append(
                                    {
                                        "form_action": action,
                                        "method": method,
                                        "payload": payload,
                                        "parameters": list(params.keys()),
                                    }
                                )
                                log.info(
                                    "possible SQL injection: form %s with payload %r",
                                    action,
                                    payload[:20],
                                )
                                break

                    except Exception as exc:
                        log.debug("probe failed: %s", exc)
                        continue

            if vulnerable_forms:
                self.results["common_vulns"].append(
                    {
                        "type": "POTENTIAL_SQL_INJECTION",
                        "severity": "HIGH",
                        "description": f"{len(vulnerable_forms)} form(s) returned database error signatures",
                        "details": {
                            "vulnerable_forms": vulnerable_forms,
                            "payloads_used": test_payloads,
                        },
                        "risk": "SQL injection can let attackers read, change or delete database data.",
                        "recommendation": "Use parameterized queries or prepared statements and validate input.",
                    }
                )
                log.warning("%d form(s) with SQL error signatures", len(vulnerable_forms))
            else:
                log.info("no SQL error signatures")

        except Exception as e:
            log.info("SQL error signature check failed: %s", e)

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
        """Send harmless marker payloads and check whether they are reflected unencoded."""
        xss_payloads = [
            '<script>alert("XSS")</script>',
            '<img src=x onerror=alert("XSS")>',
            '<svg onload=alert("XSS")>',
            "\" onmouseover=\"alert('XSS')",
            "' onfocus='alert(\"XSS\")",
            'javascript:alert("XSS")',
            '<body onload=alert("XSS")>',
            '<iframe src="javascript:alert(`XSS`)">',
        ]

        log.info("checking reflected XSS")

        # Collect parameters that can carry input
        injection_points = self._collect_injection_points()

        log.info("%d injection point(s) found", len(injection_points))

        found_xss = []

        for i, point in enumerate(injection_points[:15]):  # test at most 15 points
            point_type, url, param_name, _param_value = point

            if i % 5 == 0:
                log.debug("testing point %d/%d", i + 1, min(15, len(injection_points)))

            for payload in xss_payloads[:3]:  # first 3 payloads only
                try:
                    if point_type == "GET":
                        params = {param_name: payload}
                        response = self.session.get(url, params=params, timeout=self.timeout)
                    elif point_type == "POST":
                        data = {param_name: payload}
                        response = self.session.post(url, data=data, timeout=self.timeout)
                    else:
                        continue

                    # Is the payload reflected as-is?
                    if payload in response.text:
                        found_xss.append(
                            {
                                "type": point_type,
                                "url": url,
                                "parameter": param_name,
                                "payload": payload,
                                "response_preview": response.text[:100],
                            }
                        )
                        log.warning("reflected XSS: %s on %s", param_name, url)
                        break  # one hit per point is enough

                except Exception as exc:
                    log.debug("probe failed: %s", exc)
                    continue

        if found_xss:
            self.results["xss_vulnerabilities"] = found_xss
            log.warning("%d reflected XSS point(s)", len(found_xss))
        else:
            log.info("no reflected XSS")

    def _collect_injection_points(self) -> list[tuple]:
        """Collect query and form parameters that can carry input."""
        injection_points = []

        try:
            # 1. Query parameters of the target URL
            parsed_url = urllib.parse.urlparse(self.target_url)
            query_params = urllib.parse.parse_qs(parsed_url.query)

            for param in query_params:
                injection_points.append(("GET", self.target_url, param, query_params[param][0]))

            # 2. Form fields
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, "html.parser")

            # Forms
            forms = soup.find_all("form")
            for form in forms:
                action = form.get("action", "")
                method = form.get("method", "get").lower()
                form_url = self._make_absolute_url(action)

                inputs = form.find_all("input")
                for inp in inputs:
                    name = inp.get("name")
                    if name and inp.get("type") not in ["submit", "button", "hidden"]:
                        value = inp.get("value", "")
                        injection_points.append((method.upper(), form_url, name, value))

            # 3. Links with query parameters
            links = soup.find_all("a", href=True)
            for link in links:
                href = link["href"]
                if "?" in href:
                    full_url = self._make_absolute_url(href)
                    parsed = urllib.parse.urlparse(full_url)
                    params = urllib.parse.parse_qs(parsed.query)

                    for param in params:
                        injection_points.append(("GET", full_url, param, params[param][0]))

        except Exception as exc:
            log.debug("could not collect injection points: %s", exc)

        return injection_points

    def open_redirect_scan(self):
        """Check redirect-like parameters for redirects to an external domain."""

        test_urls = [
            "https://evil.com",
            "http://evil.com",
            "//evil.com",
            "/\\evil.com",
            "javascript:alert(1)",
        ]

        log.info("checking open redirect")

        # Collect redirect-like parameters
        redirect_points = self._collect_redirect_points()

        log.info("%d redirect parameter(s) found", len(redirect_points))

        found_redirects = []

        for point in redirect_points[:10]:  # test at most 10
            param_type, url, param_name, _original_value = point

            for test_url in test_urls[:2]:  # first 2 targets only
                try:
                    if param_type == "GET":
                        params = {param_name: test_url}
                        response = self.session.get(
                            url, params=params, timeout=self.timeout, allow_redirects=False
                        )
                    elif param_type == "POST":
                        data = {param_name: test_url}
                        response = self.session.post(
                            url, data=data, timeout=self.timeout, allow_redirects=False
                        )
                    else:
                        continue

                    # Redirect response?
                    if response.status_code in [301, 302, 303, 307, 308]:
                        location = response.headers.get("Location", "")

                        # Does it point to the external test domain?
                        if test_url in location or "evil.com" in location:
                            found_redirects.append(
                                {
                                    "url": url,
                                    "parameter": param_name,
                                    "payload": test_url,
                                    "redirect_location": location,
                                    "status_code": response.status_code,
                                }
                            )
                            log.info("open redirect: %s -> %s", param_name, location[:50])
                            break

                except Exception as exc:
                    log.debug("probe failed: %s", exc)
                    continue

        if found_redirects:
            self.results["open_redirects"] = found_redirects
            log.warning("%d open redirect(s)", len(found_redirects))
        else:
            log.info("no open redirect")

    def _collect_redirect_points(self) -> list[tuple]:
        """Collect parameters whose names suggest a redirect target."""
        redirect_points = []

        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, "html.parser")

            # 1. Query parameters of the target URL
            parsed_url = urllib.parse.urlparse(self.target_url)
            query_params = urllib.parse.parse_qs(parsed_url.query)

            redirect_keywords = ["url", "redirect", "next", "return", "goto", "target"]
            for param in query_params:
                if any(keyword in param.lower() for keyword in redirect_keywords):
                    redirect_points.append(("GET", self.target_url, param, query_params[param][0]))

            # 2. Form fields
            forms = soup.find_all("form")
            for form in forms:
                action = form.get("action", "")
                method = form.get("method", "get").lower()
                form_url = self._make_absolute_url(action)

                inputs = form.find_all("input")
                for inp in inputs:
                    name = inp.get("name")
                    if name:
                        name_lower = name.lower()
                        if any(keyword in name_lower for keyword in redirect_keywords):
                            value = inp.get("value", "")
                            redirect_points.append((method.upper(), form_url, name, value))

            # 3. Links
            links = soup.find_all("a", href=True)
            for link in links:
                href = link["href"]
                if "?" in href:
                    full_url = self._make_absolute_url(href)
                    parsed = urllib.parse.urlparse(full_url)
                    params = urllib.parse.parse_qs(parsed.query)

                    for param in params:
                        if any(keyword in param.lower() for keyword in redirect_keywords):
                            redirect_points.append(("GET", full_url, param, params[param][0]))

        except Exception as exc:
            log.debug("could not collect redirect points: %s", exc)

        return redirect_points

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
