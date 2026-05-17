"""
rate_limiter.py
===============
Singleton — brute-force / rate-limit guard (T8 Availability).

Tracks failed login attempts per username and enforces a lockout period
after a configurable number of consecutive failures.
"""

import time
import logging

log = logging.getLogger(__name__)

_MAX_ATTEMPTS    = 5
_LOCKOUT_SECONDS = 60


class RateLimiter:
    """Thread-safe* singleton rate limiter.

    (*single-threaded stdlib HTTPServer — no extra locking needed.)
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            instance = super().__new__(cls)
            instance._attempts: dict = {}  # {username: {count, locked_until}}
            cls._instance = instance
        return cls._instance

    # ── public properties ────────────────────────────────────────────────

    @property
    def max_attempts(self) -> int:
        return _MAX_ATTEMPTS

    @property
    def lockout_seconds(self) -> int:
        return _LOCKOUT_SECONDS

    # ── public interface ─────────────────────────────────────────────────

    def check(self, username: str) -> str | None:
        """Return a human-readable error if *username* is locked out, else None."""
        now = time.time()
        rec = self._attempts.setdefault(username, {"count": 0, "locked_until": 0.0})
        if rec["locked_until"] > now:
            remaining = int(rec["locked_until"] - now)
            return f"Too many failed attempts. Try again in {remaining}s."
        return None

    def record_failure(self, username: str, ip: str = "") -> None:
        """Increment failure counter; lock out when threshold is reached."""
        now = time.time()
        rec = self._attempts.setdefault(username, {"count": 0, "locked_until": 0.0})
        # Reset stale lockout
        if rec["locked_until"] > 0 and rec["locked_until"] < now:
            rec["count"] = 0
            rec["locked_until"] = 0.0
        rec["count"] += 1
        if rec["count"] >= _MAX_ATTEMPTS:
            rec["locked_until"] = now + _LOCKOUT_SECONDS
            log.warning(
                "User '%s' (IP %s) locked out after %d failed attempts.",
                username, ip, rec["count"],
            )

    def clear(self, username: str) -> None:
        """Remove failure record after a successful login."""
        self._attempts.pop(username, None)
