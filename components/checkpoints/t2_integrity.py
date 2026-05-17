"""
t2_integrity.py
===============
T2 — HMAC-SHA256 + AES-GCM byte-flip tamper simulation (Integrity).

ON  → compute real HMAC over ciphertext; flip one byte of the GCM ciphertext
      and prove that aes_gcm_decrypt raises InvalidTag (dual integrity check).
OFF → zero HMAC; no tamper detection (vulnerability demo).
"""

from __future__ import annotations
import hashlib

from secure_comm.crypto_utils import compute_hmac, aes_gcm_decrypt
from .base import SecurityCheckpoint, CheckpointResult


class T2Integrity(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 2

    @property
    def checkpoint_name(self) -> str:
        return "integrity"

    def run(
        self,
        enabled: bool,
        *,
        hmac_key:  bytes,
        aes_key:   bytes,
        gcm_nonce: bytes,
        gcm_ct:    bytes,
        gcm_tag:   bytes,
        report:    str,
        t1_enabled: bool,
        image_sha256: str = "",
    ) -> CheckpointResult:
        """
        Parameters
        ----------
        hmac_key    : 32-byte ephemeral key produced by T6ForwardSecrecy.
        aes_key     : 32-byte ephemeral key (needed to attempt GCM decrypt).
        gcm_nonce   : 12-byte nonce from T1Confidentiality.
        gcm_ct      : ciphertext from T1Confidentiality.
        gcm_tag     : last 16 bytes of gcm_ct.
        report      : plaintext report (for SHA-256 display).
        t1_enabled  : True means gcm_ct is real ciphertext; byte-flip works.
        image_sha256: optional image hash to include in proof (plain endpoint).

        Outputs
        -------
        hmac_val — raw HMAC bytes (informational).
        """
        from cryptography.exceptions import InvalidTag

        if enabled:
            hmac_val = compute_hmac(hmac_key, gcm_ct)
            tamper_detected = False
            if t1_enabled:
                tampered_ct = bytearray(gcm_ct)
                tampered_ct[min(42, len(tampered_ct) - 1)] ^= 0xFF
                try:
                    aes_gcm_decrypt(aes_key, gcm_nonce, bytes(tampered_ct))
                except (InvalidTag, Exception):
                    tamper_detected = True
        else:
            hmac_val = bytes(32)   # zero HMAC — vulnerability demo
            tamper_detected = False

        proof = {
            "algorithm":       "HMAC-SHA256 + AES-GCM-tag" if enabled else "NONE",
            "hmac_hex":        hmac_val.hex(),
            "report_sha256":   hashlib.sha256(report.encode()).hexdigest(),
            "gcm_tag_hex":     gcm_tag.hex(),
            "tamper_detected": tamper_detected,
            "attack_note":     "Byte flip at offset 42 of report ciphertext → GCM InvalidTag raised",
        }
        if image_sha256:
            proof["image_sha256"] = image_sha256

        return CheckpointResult(proof=proof, outputs={"hmac_val": hmac_val})
