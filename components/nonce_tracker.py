"""
nonce_tracker.py
================
Singleton — server-side replay-nonce registry (T5 Replay Defence).

Every inbound request supplies a 256-bit random nonce.  The tracker records
it for a configurable window; a duplicate nonce within that window is rejected
as a replay attack.
"""

import time

_NONCE_WINDOW = 60  # seconds — must match the client-claimed window


class NonceTracker:
    """Singleton nonce registry with automatic expiry clean-up."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            instance = super().__new__(cls)
            instance._seen: dict = {}  # {nonce_hex: expires_at}
            cls._instance = instance
        return cls._instance

    # ── public property ──────────────────────────────────────────────────

    @property
    def window_seconds(self) -> int:
        return _NONCE_WINDOW

    # ── public interface ─────────────────────────────────────────────────

    def check_and_record(self, nonce: str) -> bool:
        """
        Validate *nonce* and add it to the seen set.

        Returns
        -------
        True  — fresh nonce, request may proceed.
        False — duplicate nonce, replay detected.
        """
        now = time.time()
        # Evict expired nonces to keep memory bounded
        expired = [n for n, exp in list(self._seen.items()) if exp < now]
        for n in expired:
            self._seen.pop(n, None)

        if nonce in self._seen:
            return False
        self._seen[nonce] = now + _NONCE_WINDOW
        return True
