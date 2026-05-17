"""
t6_forward_secrecy.py
=====================
T6 — Ephemeral AES-256 + HMAC-256 key generation (Forward Secrecy).

ON  → generate fresh os.urandom(32) keys per request; keys are never stored.
OFF → use static hard-coded keys (vulnerability demo: compromise once → decrypt all).

This checkpoint runs FIRST in Phase 1 because T1 and T2 both depend on its outputs.
"""

from __future__ import annotations

from secure_comm.crypto_utils import generate_aes_key, generate_hmac_key
from .base import SecurityCheckpoint, CheckpointResult


class T6ForwardSecrecy(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 6

    @property
    def checkpoint_name(self) -> str:
        return "forward_secrecy"

    def run(self, enabled: bool) -> CheckpointResult:
        """
        No inputs required — generates its own ephemeral keys.

        Outputs
        -------
        aes_key  — 32-byte key consumed by T1Confidentiality and T2Integrity.
        hmac_key — 32-byte key consumed by T2Integrity.
        """
        if enabled:
            aes_key    = generate_aes_key()          # os.urandom(32)
            hmac_key   = generate_hmac_key()         # os.urandom(32)
            key_note   = "os.urandom(32) per request — never stored"
            key_reused = False
        else:
            aes_key    = b"\xaa" * 32                # static — vulnerability demo
            hmac_key   = b"\xbb" * 32
            key_note   = "STATIC KEY — same for every session!"
            key_reused = True

        proof = {
            "note":          key_note,
            "aes_key_bits":  len(aes_key) * 8,
            "hmac_key_bits": len(hmac_key) * 8,
            "reused":        key_reused,
            "attack_static": "Static key → steal once → decrypt ALL past sessions",
        }
        return CheckpointResult(
            proof=proof,
            outputs={"aes_key": aes_key, "hmac_key": hmac_key},
        )
