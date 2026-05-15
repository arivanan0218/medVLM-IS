"""
auth.py
=======
JWT-based authentication module for MedVLM Secure Communication.

Security properties:
  - Authentication  : server issues a signed JWT; client must present it
  - Integrity       : JWT payload is signed with HS256 (HMAC-SHA256)
  - Expiry          : tokens expire after configurable TTL (default 1 h)
  - Replay defence  : jti (JWT ID) nonce + optional server-side blocklist

Usage flow
----------
1. Client registers / logs in with {username, password_hash}.
2. Server calls `issue_token()` → returns a JWT string.
3. On every subsequent request the client includes the JWT in the
   `Authorization: Bearer <token>` header.
4. Server calls `verify_token()` before processing the request.
"""

import os
import uuid
import time
import hmac as _hmac
import hashlib
import base64
import json
from typing import Optional


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# Persist the JWT secret across restarts so existing tokens stay valid.
# Priority: env var JWT_SECRET > saved file > newly generated value (saved).
def _load_or_create_secret() -> str:
    env_val = os.environ.get("JWT_SECRET")
    if env_val:
        return env_val
    secret_file = os.path.join(os.path.dirname(__file__), "..", "keys", "jwt_secret.txt")
    secret_file = os.path.normpath(secret_file)
    if os.path.exists(secret_file):
        return open(secret_file).read().strip()
    secret = "medvlm_is_" + os.urandom(32).hex()
    os.makedirs(os.path.dirname(secret_file), exist_ok=True)
    open(secret_file, "w").write(secret)
    return secret

_DEFAULT_SECRET = _load_or_create_secret()
TOKEN_TTL_SECONDS = int(os.environ.get("JWT_TTL", 3600))   # 1 hour default

# In-memory revocation list (jti → expiry).  In production use Redis / DB.
_REVOKED_JTIS: dict = {}


# ---------------------------------------------------------------------------
# Minimal HS256 JWT implementation (no external PyJWT dep required at demo)
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def _hs256_sign(header_payload: str, secret: str) -> str:
    sig = _hmac.new(secret.encode(), header_payload.encode(), hashlib.sha256).digest()
    return _b64url_encode(sig)


def issue_token(subject: str, role: str = "client",
                secret: str = _DEFAULT_SECRET) -> str:
    """
    Issue a signed JWT for *subject*.

    Parameters
    ----------
    subject : username / user-id
    role    : 'client' or 'admin'
    secret  : HMAC signing key (load from env in production)

    Returns
    -------
    JWT string: header.payload.signature
    """
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "role": role,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
        "jti": str(uuid.uuid4()),   # unique token id — replay defence
    }
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = _hs256_sign(f"{h}.{p}", secret)
    return f"{h}.{p}.{sig}"


def verify_token(token: str, secret: str = _DEFAULT_SECRET,
                 required_role: Optional[str] = None) -> dict:
    """
    Verify JWT signature, expiry, and revocation status.

    Returns
    -------
    payload dict on success.

    Raises
    ------
    ValueError with descriptive message on any failure.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid token format.")

    h, p, sig = parts
    expected_sig = _hs256_sign(f"{h}.{p}", secret)

    # Constant-time comparison
    if not _hmac.compare_digest(sig.encode(), expected_sig.encode()):
        raise ValueError("Token signature verification failed.")

    try:
        payload = json.loads(_b64url_decode(p))
    except Exception:
        raise ValueError("Token payload decoding failed.")

    now = int(time.time())
    if payload.get("exp", 0) < now:
        raise ValueError("Token has expired.")

    jti = payload.get("jti", "")
    if jti in _REVOKED_JTIS:
        raise ValueError("Token has been revoked (replay attempt detected).")

    if required_role and payload.get("role") != required_role:
        raise ValueError(f"Insufficient role: required '{required_role}'.")

    return payload


def revoke_token(token: str, secret: str = _DEFAULT_SECRET) -> None:
    """Add a token's jti to the revocation list (logout / key compromise)."""
    try:
        payload = verify_token(token, secret)
        jti = payload["jti"]
        _REVOKED_JTIS[jti] = payload["exp"]
    except ValueError:
        pass  # already invalid, nothing to revoke


# ---------------------------------------------------------------------------
# Password hashing utility
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: bytes = None) -> tuple[str, str]:
    """
    Hash a password with PBKDF2-HMAC-SHA256.

    Returns (hex_hash, hex_salt).
    """
    if salt is None:
        salt = os.urandom(32)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return dk.hex(), salt.hex()


def verify_password(password: str, stored_hash: str, stored_salt: str) -> bool:
    """Verify a password against stored PBKDF2 hash. Constant-time."""
    salt = bytes.fromhex(stored_salt)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return _hmac.compare_digest(dk.hex(), stored_hash)
