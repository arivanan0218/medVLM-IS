"""
key_store.py
============
Singleton — server RSA-4096 key pair lifecycle management.

Call `KeyStore().initialize(keys_dir)` once at startup.
All other code accesses the ready key via `KeyStore().private_key`.
"""

import logging
from pathlib import Path

from secure_comm.key_manager import generate_and_save_keypair, load_keypair

log = logging.getLogger(__name__)


class KeyStore:
    """Singleton holder for the server's long-term RSA-4096 key pair."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            instance = super().__new__(cls)
            instance._private_key = None
            instance._keys_dir = "keys"
            cls._instance = instance
        return cls._instance

    # ── initialisation ───────────────────────────────────────────────────

    def initialize(self, keys_dir: str = "keys") -> None:
        """
        Ensure the server key pair exists on disk and load it into memory.

        Safe to call multiple times — re-loads if the path changes.
        """
        self._keys_dir = keys_dir
        Path(keys_dir).mkdir(parents=True, exist_ok=True)

        if not (Path(keys_dir) / "server_private.pem").exists():
            log.info("Generating server RSA-4096 key pair …")
            generate_and_save_keypair("server", keys_dir=keys_dir)

        self._private_key, _ = load_keypair("server", keys_dir=keys_dir)
        log.info("Server RSA-4096 key loaded.")

    # ── public properties ────────────────────────────────────────────────

    @property
    def private_key(self):
        """Return the loaded RSA private key object."""
        if self._private_key is None:
            raise RuntimeError(
                "KeyStore not initialized — call KeyStore().initialize() at startup."
            )
        return self._private_key

    @property
    def keys_dir(self) -> str:
        return self._keys_dir
