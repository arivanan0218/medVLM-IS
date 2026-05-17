"""
t3_authentication.py
====================
T3 — JWT HS256 authentication gate (Authentication).

ON  → emit verified JWT claims as proof that identity was established.
OFF → emit the ATTACK SCENARIO: what an unauthenticated caller receives.
      The pipeline continues (educational demo of the vulnerability),
      and a "breach" event is emitted by the stream handler so the UI
      can show a clear security-breach indicator.
"""

from __future__ import annotations
from .base import SecurityCheckpoint, CheckpointResult


class T3Authentication(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 3

    @property
    def checkpoint_name(self) -> str:
        return "authentication"

    def run(
        self,
        enabled: bool,
        *,
        jwt_payload: dict,
        claims:      dict,
        now_ts:      int,
    ) -> CheckpointResult:
        """
        Parameters
        ----------
        jwt_payload : decoded JWT payload dict (sub, jti, iat, exp, …).
        claims      : result of verify_token() — fallback if jwt_payload missing.
        now_ts      : current Unix timestamp.

        Returns
        -------
        ON  → proof of verified identity.
        OFF → proof of the attack scenario (anonymous access, no credentials).
        """
        if enabled:
            proof = {
                "algorithm":     "JWT HS256",
                "sub":           jwt_payload.get("sub", claims["sub"]),
                "jti":           jwt_payload.get("jti", ""),
                "iat":           jwt_payload.get("iat", now_ts),
                "exp":           jwt_payload.get("exp", now_ts + 3600),
                "password_kdf":  "PBKDF2-HMAC-SHA256",
                "kdf_iters":     200_000,
                "attack_anon":   "curl -X POST /infer/plain  → HTTP 401 Unauthorized",
                "attack_forged": "Bearer eyJ…fakesig  → HTTP 403 Forbidden",
            }
        else:
            # Vulnerability demo — show what an attacker receives with no credentials
            proof = {
                "algorithm":       "NONE — no authentication required",
                "attack_cmd":      "curl -s -X POST /infer/plain -F image=@xray.jpg",
                "http_status":     "200 OK — report returned to anonymous caller!",
                "caller_identity": "unknown — no credentials required",
                "access_control":  "NONE — any HTTP client succeeds",
                "phi_exposed":     "full radiology report in response",
                "pipeline_status": "BREACH — authentication gate bypassed",
                "note":            (
                    "Without T3, any caller can obtain a patient report. "
                    "Enable T3 to require JWT HS256 + PBKDF2 verification."
                ),
            }

        return CheckpointResult(proof=proof)
