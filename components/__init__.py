"""
components — singleton service layer for MedVLM-IS.

Services
--------
  KeyStore         — server RSA-4096 key pair (initialize once at startup)
  UserStore        — user registry + PBKDF2 password hashing
  RateLimiter      — brute-force lockout (T8 Availability guard)
  NonceTracker     — replay-nonce registry (T5 Replay Defence)
  InferenceService — MedVLM AI model facade (lazy model load)
  multipart_parser — stateless form-data parser (no singleton needed)

Security checkpoints (T1–T8)
-----------------------------
  from components.checkpoints import T1Confidentiality, T2Integrity, …

Usage
-----
    from components import KeyStore, UserStore
    from components.checkpoints import T6ForwardSecrecy, T1Confidentiality

    KeyStore().initialize(keys_dir="keys")     # once at startup
    token = UserStore().login(username, pwd, ip)
"""

from .rate_limiter      import RateLimiter
from .nonce_tracker     import NonceTracker
from .user_store        import UserStore
from .key_store         import KeyStore
from .inference_service import InferenceService
from .                  import multipart_parser
from .                  import checkpoints

__all__ = [
    "RateLimiter",
    "NonceTracker",
    "UserStore",
    "KeyStore",
    "InferenceService",
    "multipart_parser",
    "checkpoints",
]
