"""
t4_non_repudiation.py
=====================
T4 — RSA-PSS-SHA256 digital signature (Non-repudiation).

ON  → sign SHA-256(message) with the server's 4096-bit private key.
OFF → no signature produced (vulnerability demo).
"""

from __future__ import annotations

from secure_comm.crypto_utils import rsa_sign, sha256_hash
from components.key_store import KeyStore
from .base import SecurityCheckpoint, CheckpointResult


class T4NonRepudiation(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 4

    @property
    def checkpoint_name(self) -> str:
        return "non_repudiation"

    def run(
        self,
        enabled: bool,
        *,
        message:           bytes,
        signed_over_label: str = "SHA256(message)",
    ) -> CheckpointResult:
        """
        Parameters
        ----------
        message           : bytes to sign — callers pass report.encode() or image_bytes.
        signed_over_label : human-readable description shown in the proof panel.

        Outputs
        -------
        signature — raw RSA-PSS signature bytes.
        sig_hex   — hex-encoded signature string.
        """
        if enabled:
            sig_input = sha256_hash(message).encode()
            signature = rsa_sign(sig_input, KeyStore().private_key)
            sig_hex   = signature.hex()
            sig_bytes = len(signature)
        else:
            signature = b""
            sig_hex   = ""
            sig_bytes = 0

        proof = {
            "algorithm":       "RSA-PSS-SHA256" if enabled else "NONE",
            "key_bits":        KeyStore().private_key.key_size,
            "signature_bytes": sig_bytes,
            "signed_over":     signed_over_label if enabled else "—",
            "sig_prefix":      (sig_hex[:32] + "…") if sig_hex else "",
            "attack_note":     "Modify report → PSS verify raises InvalidSignature → rejected",
        }
        return CheckpointResult(
            proof=proof,
            outputs={"signature": signature, "sig_hex": sig_hex},
        )
