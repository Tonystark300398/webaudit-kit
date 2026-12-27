"""TLS checks: certificate trust and expiry, negotiated protocol, legacy protocol support."""

from __future__ import annotations

import datetime as _dt
import logging
import os
import socket
import ssl
import tempfile
import warnings
from typing import Any
from urllib.parse import urlparse

log = logging.getLogger(__name__)

EXPIRY_WARNING_DAYS = 30
_LEGACY = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}

# Products that re-sign HTTPS traffic (antivirus web shields, corporate and ISP proxies,
# debugging proxies). Matched case-insensitively against the presented certificate's issuer.
INTERCEPTION_PRODUCTS = (
    "kaspersky",
    "eset",
    "avast",
    "avg ",
    "bitdefender",
    "norton",
    "symantec",
    "mcafee",
    "trend micro",
    "sophos",
    "webroot",
    "fortinet",
    "fortigate",
    "zscaler",
    "palo alto",
    "netskope",
    "forcepoint",
    "blue coat",
    "bluecoat",
    "check point",
    "checkpoint",
    "cisco umbrella",
    "barracuda",
    "untangle",
    "watchguard",
    "viettel",
    "mitmproxy",
    "fiddler",
    "do_not_trust",
    "charles proxy",
    "portswigger",
    "burp",
)
_INTERCEPTION_WORDS = ("proxy", "inspection", "intercept", "web filter", "ssl filter", "firewall")


def _name(entries: Any) -> str:
    parts = []
    for rdn in entries or ():
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                parts.append(f"{'CN' if key == 'commonName' else 'O'}={value}")
    return ", ".join(parts)


def _decode_der(der: bytes) -> dict[str, Any]:
    """Subject, issuer and names of a DER certificate (empty if this Python cannot decode it)."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None or not der:
        return {}
    handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)  # noqa: SIM115
    try:
        handle.write(ssl.DER_cert_to_PEM_cert(der))
        handle.close()
        return dict(decode(handle.name))
    except (ssl.SSLError, ValueError, OSError):
        return {}
    finally:
        handle.close()
        os.unlink(handle.name)


def _names_host(cert: dict[str, Any], host: str) -> bool:
    """True if the certificate's SAN or CN covers ``host`` (one-label wildcards allowed)."""
    names = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    if not names:
        names = [v for rdn in cert.get("subject", ()) for k, v in rdn if k == "commonName"]
    host = host.lower().rstrip(".")
    for name in (n.lower().rstrip(".") for n in names):
        if name == host or (
            name.startswith("*.") and host.endswith(name[1:]) and host.count(".") == name.count(".")
        ):
            return True
    return False


def detect_interception(
    host: str, cert: dict[str, Any], verify_error: str | None
) -> dict[str, Any]:
    """Decide whether a failed verification looks like local HTTPS interception.

    Interception software re-signs every site with its own root, so the presented
    certificate is typically issued by a known product, or does not even name the host.
    """
    issuer = _name(cert.get("issuer")) or ""
    subject = _name(cert.get("subject")) or ""
    result: dict[str, Any] = {"suspected": False, "issuer": issuer, "product": None, "reason": None}
    if not verify_error or not cert:
        return result
    lowered = " ".join(str(v) for rdn in cert.get("issuer", ()) for _, v in rdn).lower() + " "
    product = next((p.strip() for p in INTERCEPTION_PRODUCTS if p in lowered), None)
    if product:
        result.update(suspected=True, product=product, reason=f"issued by {issuer}")
    elif any(word in lowered for word in _INTERCEPTION_WORDS):
        result.update(suspected=True, reason=f"issuer looks like an inspection proxy: {issuer}")
    elif not _names_host(cert, host):
        kind = "self-signed " if issuer and issuer == subject else ""
        result.update(
            suspected=True,
            reason=f"the {kind}certificate presented is not for {host} (issuer: {issuer or 'unknown'})",
        )
    return result


def _connect(host: str, port: int, context: ssl.SSLContext, timeout: float) -> ssl.SSLSocket:
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        return context.wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise


def _legacy_supported(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """True/False if the server accepts/refuses ``version``; None if this client cannot test it."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # we only test the handshake, nothing is sent
        with warnings.catch_warnings():  # testing deprecated versions is the point here
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _connect(host, port, context, timeout):
            return True
    except ssl.SSLError as exc:
        # The local OpenSSL may refuse to offer the protocol at all.
        text = str(exc).lower()
        if "no protocols available" in text or "unsupported protocol" in text:
            return None
        return False
    except OSError:
        return False


def check_tls(url: str, timeout: float = 8.0, test_legacy: bool = True) -> dict[str, Any]:
    """Inspect the TLS endpoint of ``url``'s host (port 443 unless the URL says otherwise).

    Never raises; problems are reported in ``error`` / ``verify_error``.
    """
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port if parsed.scheme == "https" and parsed.port else 443
    result: dict[str, Any] = {
        "host": host,
        "port": port,
        "reachable": False,
        "verified": False,
        "verify_error": None,
        "protocol": None,
        "cipher": None,
        "certificate": None,
        "legacy_protocols": {},
        "interception": {"suspected": False},
        "error": None,
    }
    if not host:
        result["error"] = "no host in URL"
        return result

    try:
        with _connect(host, port, ssl.create_default_context(), timeout) as tls:
            result["reachable"] = True
            result["verified"] = True
            result["protocol"] = tls.version()
            cipher = tls.cipher()
            result["cipher"] = cipher[0] if cipher else None
            cert: dict[str, Any] = dict(tls.getpeercert() or {})
    except ssl.SSLCertVerificationError as exc:
        result["reachable"] = True
        result["verify_error"] = exc.verify_message or str(exc)
        cert = {}  # Python exposes certificate details only after a verified handshake
        # Handshake again without verification, to learn the protocol and cipher and
        # who issued the certificate we were shown.
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        presented: dict[str, Any] = {}
        try:
            with _connect(host, port, loose, timeout) as tls:
                result["protocol"] = tls.version()
                cipher = tls.cipher()
                result["cipher"] = cipher[0] if cipher else None
                presented = _decode_der(tls.getpeercert(binary_form=True) or b"")
        except (ssl.SSLError, OSError):
            pass
        if presented:
            result["presented"] = {
                "subject": _name(presented.get("subject")),
                "issuer": _name(presented.get("issuer")),
            }
        result["interception"] = detect_interception(host, presented, result["verify_error"])
        if result["interception"]["suspected"]:
            log.warning(
                "HTTPS to %s appears to be intercepted on this machine: %s",
                host,
                result["interception"]["reason"],
            )
            # Protocol and legacy results describe the interceptor, not the site.
            test_legacy = False
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc) or exc.__class__.__name__
        log.info("TLS check could not connect to %s:%s: %s", host, port, result["error"])
        return result

    if cert:
        not_after = cert.get("notAfter")
        expires = (
            _dt.datetime.fromtimestamp(
                ssl.cert_time_to_seconds(str(not_after)), tz=_dt.timezone.utc
            )
            if not_after
            else None
        )
        result["certificate"] = {
            "subject": _name(cert.get("subject")),
            "issuer": _name(cert.get("issuer")),
            "not_after": expires.isoformat() if expires else None,
            "days_left": (expires - _dt.datetime.now(_dt.timezone.utc)).days if expires else None,
            "san": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"][:20],
        }

    if test_legacy:
        result["legacy_protocols"] = {
            name: _legacy_supported(host, port, version, timeout)
            for name, version in _LEGACY.items()
        }
    log.info(
        "TLS %s:%s protocol=%s verified=%s", host, port, result["protocol"], result["verified"]
    )
    return result
