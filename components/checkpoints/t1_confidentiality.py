"""
t1_confidentiality.py
=====================
T1 — AES-256-GCM report encryption (Confidentiality).

ON  → encrypt report with the ephemeral AES key from T6.
OFF → zero nonce, report stored as plaintext (vulnerability demo).
"""

from __future__ import annotations
import json

from secure_comm.crypto_utils import aes_gcm_encrypt
from .base import SecurityCheckpoint, CheckpointResult


class T1Confidentiality(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 1

    @property
    def checkpoint_name(self) -> str:
        return "confidentiality"

    def run(self, enabled: bool, *, aes_key: bytes, report: str) -> CheckpointResult:
        """
        Parameters
        ----------
        aes_key : 32-byte ephemeral key produced by T6ForwardSecrecy.
        report  : plaintext radiology report string.

        Outputs
        -------
        gcm_nonce, gcm_ct, gcm_tag — consumed by T2Integrity.
        """
        wire_plain = json.dumps({"report": report})

        if enabled:
            gcm_nonce, gcm_ct = aes_gcm_encrypt(aes_key, report.encode())
            gcm_tag  = gcm_ct[-16:]
            algo     = "AES-256-GCM"
            key_wrap = "RSA-4096-OAEP"
        else:
            gcm_nonce = bytes(12)          # zero nonce — vulnerability demo
            gcm_ct    = report.encode()    # plaintext — no encryption
            gcm_tag   = bytes(16)
            algo      = "NONE — plaintext"
            key_wrap  = "NONE"

        proof = {
            "algorithm":   algo,
            "key_bits":    len(aes_key) * 8,
            "nonce_hex":   gcm_nonce.hex(),
            "gcm_tag_hex": gcm_tag.hex(),
            "ct_bytes":    len(gcm_ct),
            "key_wrap":    key_wrap,
            "wire_json":   wire_plain,
        }
        return CheckpointResult(
            proof=proof,
            outputs={"gcm_nonce": gcm_nonce, "gcm_ct": gcm_ct, "gcm_tag": gcm_tag},
        )
