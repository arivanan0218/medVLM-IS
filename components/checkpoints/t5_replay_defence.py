"""
t5_replay_defence.py
====================
T5 — Per-response nonce stamping (Replay Defence).

ON  → stamp a fresh 256-bit random nonce on every response envelope.
OFF → use a static all-zeros nonce (vulnerability demo: replayable).

Note: the inbound client nonce is validated BEFORE the SSE stream opens
(in the handler, using NonceTracker directly).  This checkpoint only
records and emits the outbound server-side proof.
"""

from __future__ import annotations
import os

from components.nonce_tracker import NonceTracker
from .base import SecurityCheckpoint, CheckpointResult


class T5ReplayDefence(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 5

    @property
    def checkpoint_name(self) -> str:
        return "replay_defence"

    def run(
        self,
        enabled: bool,
        *,
        client_nonce:   str,
        nonce_provided: bool,
        now_ts:         int,
    ) -> CheckpointResult:
        """
        Parameters
        ----------
        client_nonce   : nonce the client sent (already validated upstream).
        nonce_provided : whether the client actually sent a nonce field.
        now_ts         : current Unix timestamp.

        Outputs
        -------
        server_nonce — hex nonce stamped on this response.
        """
        tracker      = NonceTracker()
        server_nonce = os.urandom(32).hex() if enabled else "0" * 64

        client_display = (
            (client_nonce[:32] + "…") if len(client_nonce) > 32 else client_nonce
        )

        proof = {
            "nonce_hex":      server_nonce,
            "client_nonce":   client_display,
            "nonce_bits":     256,
            "timestamp":      now_ts,
            "window_sec":     tracker.window_seconds,
            "nonce_provided": nonce_provided,
            "replay_blocked": enabled,
            "attack_note":    "Same nonce replayed within 60s → HTTP 400 Replay detected",
        }
        return CheckpointResult(proof=proof, outputs={"server_nonce": server_nonce})
