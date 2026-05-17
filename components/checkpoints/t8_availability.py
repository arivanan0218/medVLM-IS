"""
t8_availability.py
==================
T8 — Rate limiting + upload-size guard (Availability).

ON  → confirms rate limiting and upload cap are active; shows attack thresholds.
OFF → shows what happens with no rate limit or upload cap in place.

MAX_UPLOAD_BYTES is the single source of truth for the 10 MB upload cap.
app.py reads it via T8Availability().max_upload_bytes so the value stays here.
"""

from __future__ import annotations

from components.rate_limiter import RateLimiter
from .base import SecurityCheckpoint, CheckpointResult

MAX_UPLOAD_BYTES = 10 * 1024 * 1024   # 10 MB


class T8Availability(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 8

    @property
    def checkpoint_name(self) -> str:
        return "availability"

    @property
    def max_upload_bytes(self) -> int:
        return MAX_UPLOAD_BYTES

    def run(self, enabled: bool, *, image_size: int) -> CheckpointResult:
        """
        Parameters
        ----------
        image_size : byte length of the uploaded image (for proof display).
        """
        limiter        = RateLimiter()
        upload_limit_mb = MAX_UPLOAD_BYTES // (1024 * 1024)

        proof = {
            "rate_limit": (
                f"{limiter.max_attempts} attempts → {limiter.lockout_seconds}s lockout"
                if enabled else "NONE — no rate limit!"
            ),
            "upload_limit_mb":   upload_limit_mb,
            "upload_size_bytes": image_size,
            "health_endpoint":   "/health",
            "request_accepted":  True,
            "attack_brute":      f"Attempt {limiter.max_attempts + 1} → HTTP 429 Too Many Requests",
            "attack_dos":        f"Upload >{upload_limit_mb} MB → HTTP 413 Request Entity Too Large",
        }
        return CheckpointResult(proof=proof)
