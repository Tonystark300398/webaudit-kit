"""Content discovery: look for unlinked files and folders from a wordlist.

Each word is requested once with GET (read only, no parameters). Before that,
two random paths are requested to learn how the site answers for pages that do
not exist, so "soft 404" pages (200 OK for everything) are not reported.
Every request goes through the scan controls (rate limit, scope, stop).
"""

from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from webaudit.core import http

log = logging.getLogger(__name__)

TIMEOUT = 8
MAX_WORDS = 5000
SNIPPET = 2048

# A short built-in list: common admin areas, backups, VCS folders, configs and
# framework debug endpoints. Paths ending in "/" are folders.
BUILTIN_WORDLIST: tuple[str, ...] = (
    "admin/",
    "administrator/",
    "admin.php",
    "login",
    "login.php",
    "wp-admin/",
    "wp-login.php",
    "user/login",
    "dashboard/",
    "panel/",
    "cpanel/",
    "manager/html",
    "console/",
    "phpmyadmin/",
    "pma/",
    "adminer.php",
    "backup/",
    "backups/",
    "bak/",
    "old/",
    "new/",
    "temp/",
    "tmp/",
    "test/",
    "tests/",
    "dev/",
    "staging/",
    "beta/",
    "uploads/",
    "ftp/",
    "pub/",
    "metrics",
    "api-docs/",
    "export/",
    "dump/",
    "files/",
    "private/",
    "logs/",
    "log/",
    "error.log",
    "debug.log",
    "install/",
    "setup/",
    "install.php",
    "config.php.bak",
    "config.php~",
    "config.old",
    "wp-config.php.bak",
    "wp-config.php~",
    "web.config",
    "web.config.bak",
    ".htaccess",
    ".htpasswd",
    ".DS_Store",
    ".svn/entries",
    ".hg/",
    ".bzr/",
    "CVS/Root",
    ".idea/workspace.xml",
    ".vscode/settings.json",
    "composer.json",
    "composer.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "Gemfile",
    "requirements.txt",
    "Dockerfile",
    ".dockerignore",
    "Makefile",
    "backup.zip",
    "backup.tar.gz",
    "site.zip",
    "www.zip",
    "db.sql",
    "database.sql",
    "dump.sql",
    "data.json",
    "api/",
    "api/v1/",
    "graphql",
    "graphiql",
    "swagger.json",
    "swagger-ui.html",
    "v2/api-docs",
    "actuator",
    "actuator/env",
    "actuator/health",
    "actuator/heapdump",
    "server-info",
    "elmah.axd",
    "trace.axd",
    "_profiler/",
    "debug/",
    "status",
    "health",
    "info.php",
    "test.php",
    "phpinfo.php",
    "crossdomain.xml",
    "sitemap.xml",
    ".well-known/security.txt",
    "readme.html",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
)

# Hits on these are worth more than "found something": (substring, severity, why)
_SENSITIVE: tuple[tuple[str, str, str], ...] = (
    (".htpasswd", "High", "password hashes for HTTP authentication"),
    ("actuator/env", "High", "Spring Boot environment, often with secrets"),
    ("actuator/heapdump", "High", "a JVM memory dump that can contain secrets"),
    (".sql", "High", "a database dump"),
    ("backup.", "High", "a site backup archive"),
    ("site.zip", "High", "a site backup archive"),
    ("www.zip", "High", "a site backup archive"),
    (".bak", "High", "a backup copy of a configuration file"),
    ("config.php~", "High", "an editor backup of a configuration file"),
    ("wp-config.php~", "High", "an editor backup of a configuration file"),
    ("config.old", "High", "an old configuration file"),
    (".svn/", "Medium", "Subversion metadata that can reveal source code"),
    (".hg/", "Medium", "Mercurial metadata that can reveal source code"),
    (".bzr/", "Medium", "Bazaar metadata that can reveal source code"),
    ("CVS/", "Medium", "CVS metadata that can reveal source code"),
    (".idea/", "Low", "IDE project files"),
    (".vscode/", "Low", "editor settings"),
    (".DS_Store", "Low", "a macOS folder index that lists file names"),
    ("error.log", "Medium", "a server or application log"),
    ("debug.log", "Medium", "a server or application log"),
    ("logs/", "Medium", "a log folder"),
    ("phpinfo.php", "Medium", "full PHP configuration"),
    ("info.php", "Medium", "possibly full PHP configuration"),
    ("elmah.axd", "Medium", "the ELMAH error log"),
    ("trace.axd", "Medium", "ASP.NET request traces"),
    ("_profiler/", "Medium", "the Symfony profiler"),
    ("graphiql", "Low", "an interactive GraphQL console"),
    ("install", "Medium", "an installer that may still be usable"),
    ("setup/", "Medium", "an installer that may still be usable"),
    ("adminer.php", "Medium", "a database admin tool"),
    ("phpmyadmin/", "Medium", "a database admin tool"),
    ("pma/", "Medium", "a database admin tool"),
    ("manager/html", "Medium", "the Tomcat manager"),
    ("composer.", "Low", "dependency manifest with exact versions"),
    ("package", "Low", "dependency manifest with exact versions"),
    ("yarn.lock", "Low", "dependency manifest with exact versions"),
    ("requirements.txt", "Low", "dependency manifest with exact versions"),
    ("Gemfile", "Low", "dependency manifest with exact versions"),
    ("Dockerfile", "Low", "build instructions for the server image"),
    ("web.config", "Medium", "IIS configuration"),
    (".htaccess", "Low", "Apache configuration"),
)

_ADMIN = ("admin", "login", "dashboard", "panel", "cpanel", "console", "manager", "wp-login")


@dataclass
class Hit:
    url: str
    path: str
    status: int
    length: int
    content_type: str
    severity: str  # High / Medium / Low / Info
    reason: str
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_wordlist(path: str | Path) -> list[str]:
    """Read a wordlist file: one path per line, ``#`` comments and blank lines ignored."""
    words = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        word = line.strip()
        if word and not word.startswith("#"):
            words.append(word.lstrip("/"))
    return words


_LISTING = re.compile(
    r"<title>\s*(?:Index of /|listing directory /|Directory listing for /)", re.IGNORECASE
)


def _classify(path: str, status: int, body: str = "") -> tuple[str, str]:
    lowered = path.lower()
    if status == 200 and _LISTING.search(body[:4096]):
        return "Medium", "Directory listing is enabled, so every file name in it is visible."
    if status == 200:
        for marker, severity, why in _SENSITIVE:
            if marker.lower() in lowered:
                return severity, f"Publicly readable: {why}."
        if any(word in lowered for word in _ADMIN):
            return "Info", "Login or admin interface found."
        return "Info", "Unlinked resource is reachable."
    if status in (401, 403):
        return "Info", f"Exists but is protected (HTTP {status})."
    return "Info", f"Answered HTTP {status}."


@dataclass
class _Baseline:
    status: int
    length: int
    body: str


def _fetch(url: str) -> requests.Response | None:
    try:
        return http.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True)
    except (requests.RequestException, OSError) as exc:
        if isinstance(exc, http.RequestCancelled):
            raise
        log.debug("discovery request failed for %s: %s", url, exc)
        return None


def _read(response: requests.Response, limit: int = 65_536) -> str:
    try:
        raw = response.raw.read(limit, decode_content=True) if response.raw else b""
    except Exception:
        raw = b""
    finally:
        response.close()
    encoding = response.encoding or "utf-8"
    return raw.decode(encoding, errors="replace")


def _looks_like(body: str, status: int, baseline: list[_Baseline]) -> bool:
    for base in baseline:
        if base.status != status:
            continue
        if body == base.body:
            return True
        longest = max(len(body), base.length, 1)
        if abs(len(body) - base.length) / longest < 0.1 and body[:200] == base.body[:200]:
            return True
    return False


def discover(
    url: str,
    words: Iterable[str] | None = None,
    extensions: Iterable[str] = (),
    max_words: int = MAX_WORDS,
) -> dict[str, Any]:
    """Request each word under the site root of ``url`` and return the paths that exist.

    ``extensions`` (for example ``[".php", ".bak"]``) are appended to every word
    that has no extension and is not a folder. The list is cut at ``max_words``.
    """
    parts = urlparse(url)
    root = f"{parts.scheme}://{parts.netloc}/"
    candidates: list[str] = []
    for word in words if words is not None else BUILTIN_WORDLIST:
        word = word.strip().lstrip("/")
        if not word:
            continue
        candidates.append(word)
        last = word.rsplit("/", 1)[-1]
        if extensions and not word.endswith("/") and "." not in last:
            candidates.extend(
                word + (ext if ext.startswith(".") else "." + ext) for ext in extensions
            )
    unique = list(dict.fromkeys(candidates))
    truncated = len(unique) > max_words
    unique = unique[:max_words]

    baseline: list[_Baseline] = []
    for probe in (f"webaudit-{secrets.token_hex(6)}", f"webaudit-{secrets.token_hex(6)}/"):
        response = _fetch(urljoin(root, probe))
        if response is not None:
            status = response.status_code
            body = _read(response)
            baseline.append(_Baseline(status, len(body), body))
    soft_404 = any(b.status == 200 for b in baseline)

    hits: list[Hit] = []
    for word in unique:
        target = urljoin(root, word)
        response = _fetch(target)
        if response is None:
            continue
        status = response.status_code
        if status in (404, 410) or status >= 500 or 300 <= status < 400:
            response.close()
            continue
        if status not in (200, 401, 403):
            response.close()
            continue
        content_type = response.headers.get("Content-Type", "")
        body = _read(response)
        if _looks_like(body, status, baseline):
            continue
        http.note_body(target, body)
        severity, reason = _classify(word, status, body)
        hits.append(
            Hit(
                target,
                "/" + word,
                status,
                len(body),
                content_type,
                severity,
                reason,
                body[:SNIPPET] if status == 200 else "",
            )
        )
    return {
        "root": root,
        "words_tried": len(unique),
        "truncated": truncated,
        "soft_404": soft_404,
        "hits": [h.to_dict() for h in hits],
    }
