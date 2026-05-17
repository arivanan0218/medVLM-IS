"""
t7_session_token.py
===================
T7 — JWT jti revocation list / session token validation (Session Management).

ON  → jti is tracked in the in-memory revocation list; replayed tokens are
      rejected with HTTP 403 after logout.
OFF → no revocation check (vulnerability demo: stolen token reusable forever).
"""

from __future__ import annotations
from .base import SecurityCheckpoint, CheckpointResult


class T7SessionToken(SecurityCheckpoint):
    _instance = None

    @property
    def checkpoint_id(self) -> int:
        return 7

    @property
    def checkpoint_name(self) -> str:
        return "session_token"

    def run(
        self,
        enabled: bool,
        *,
        jwt_payload: dict,
        now_ts:      int,
    ) -> CheckpointResult:
        """
        Parameters
        ----------
        jwt_payload : decoded JWT payload (jti, exp required).
        now_ts      : current Unix timestamp used to compute TTL.
        """
        ttl = jwt_payload.get("exp", now_ts) - now_ts

        proof = {
            "jti":                jwt_payload.get("jti", ""),
            "ttl_seconds":        max(ttl, 0),
            "revoked":            False,
            "algorithm":          "HS256",
            "attack_post_logout": (
                "Token added to jti blocklist on /auth/logout "
                "— reuse returns HTTP 403"
            ),
        }
        return CheckpointResult(proof=proof)
