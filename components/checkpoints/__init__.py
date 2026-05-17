"""
checkpoints — one singleton per T1–T8 security checkpoint.

Each class:
  - Inherits SecurityCheckpoint (singleton __new__ + as_event helper).
  - Implements run(enabled, **kwargs) → CheckpointResult.
  - Carries zero per-request mutable state; all state lives in kwargs / outputs.

Execution order in the SSE pipeline
-------------------------------------
PHASE 1 (before inference)
  T3Authentication   — verify JWT claims
  T7SessionToken     — validate jti TTL / revocation
  T6ForwardSecrecy   — generate ephemeral AES + HMAC keys  ← outputs used below

PHASE 2 (after inference)
  T1Confidentiality  — AES-256-GCM encrypt report          ← consumes T6 keys
  T2Integrity        — HMAC-SHA256 + GCM byte-flip test    ← consumes T6 keys + T1 outputs
  T4NonRepudiation   — RSA-PSS sign report
  T5ReplayDefence    — stamp server response nonce
  T8Availability     — confirm rate-limit / upload guards
"""

from .t1_confidentiality  import T1Confidentiality
from .t2_integrity        import T2Integrity
from .t3_authentication   import T3Authentication
from .t4_non_repudiation  import T4NonRepudiation
from .t5_replay_defence   import T5ReplayDefence
from .t6_forward_secrecy  import T6ForwardSecrecy
from .t7_session_token    import T7SessionToken
from .t8_availability     import T8Availability

__all__ = [
    "T1Confidentiality",
    "T2Integrity",
    "T3Authentication",
    "T4NonRepudiation",
    "T5ReplayDefence",
    "T6ForwardSecrecy",
    "T7SessionToken",
    "T8Availability",
]
