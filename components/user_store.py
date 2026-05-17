"""
user_store.py
=============
Singleton — in-memory user registry with PBKDF2 password hashing.

Responsibilities
----------------
* Register new users (hash password, optionally cache RSA public key).
* Authenticate users (verify PBKDF2 hash, issue JWT).
* Delegate brute-force protection to RateLimiter.

In production: swap the in-memory dict for a database backend while
keeping the same public interface.
"""

import logging
from pathlib import Path

from secure_comm.auth import hash_password, verify_password, issue_token
from .rate_limiter import RateLimiter

log = logging.getLogger(__name__)


class UserStore:
    """Singleton user registry."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            instance = super().__new__(cls)
            # {username: {"hash": str, "salt": str, "public_key_pem": str|None}}
            instance._db: dict = {}
            cls._instance = instance
        return cls._instance

    # ── public interface ─────────────────────────────────────────────────

    def register(
        self,
        username: str,
        password: str,
        client_pub_pem: bytes = None,
        keys_dir: str = "keys",
    ) -> None:
        """
        Register a new user.

        Raises ValueError on validation failure or duplicate username.
        """
        if username in self._db:
            raise ValueError(f"Username '{username}' already exists.")
        if not (3 <= len(username) <= 64):
            raise ValueError("Username must be 3–64 characters.")
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")

        pw_hash, pw_salt = hash_password(password)
        record: dict = {"hash": pw_hash, "salt": pw_salt, "public_key_pem": None}

        if client_pub_pem:
            pub_path = Path(keys_dir) / f"{username}_public.pem"
            pub_path.write_bytes(client_pub_pem)
            record["public_key_pem"] = client_pub_pem.decode()

        self._db[username] = record
        log.info("Registered user: %s", username)

    def login(self, username: str, password: str, ip: str = "") -> str:
        """
        Authenticate *username* with *password*.

        Returns
        -------
        Signed JWT string on success.

        Raises
        ------
        ValueError — wrong credentials, locked out, or unknown username.
        """
        limiter = RateLimiter()
        blocked = limiter.check(username)
        if blocked:
            raise ValueError(blocked)

        record = self._db.get(username)
        if not record or not verify_password(password, record["hash"], record["salt"]):
            limiter.record_failure(username, ip)
            raise ValueError("Invalid username or password.")

        limiter.clear(username)
        token = issue_token(subject=username, role="client")
        log.info("Login OK: %s from %s", username, ip)
        return token

    def exists(self, username: str) -> bool:
        return username in self._db
