"""Shared HTTP settings for all checks."""

from webaudit import __version__

USER_AGENT = f"webaudit-kit/{__version__} (+https://github.com/Tonystark300398/webaudit-kit)"
DEFAULT_HEADERS = {"User-Agent": USER_AGENT}
DEFAULT_TIMEOUT = 10.0
