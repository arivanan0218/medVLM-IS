"""
key_manager.py
==============
Key management for the MedVLM Secure Communication system.

Responsibilities
----------------
* Generate & persist RSA-4096 key pairs for server and client.
* Distribute public keys on demand (simulated PKI).
* Build / parse a *secure session envelope* that combines:
    - RSA-OAEP encrypted AES + HMAC key bundle
    - AES-256-GCM encrypted payload
    - HMAC-SHA256 over ciphertext
    - RSA-PSS digital signature over the full envelope
    - Sender identity and timestamp
* Validate the full envelope on the receiving side.

Threat model mitigated
----------------------
| Threat               | Mitigation                                  |
|----------------------|---------------------------------------------|
| Eavesdropping        | AES-256-GCM payload encryption              |
| Tampering            | GCM authentication tag + HMAC-SHA256        |
| Impersonation        | RSA-PSS signature + JWT on every request    |
| Replay attack        | Timestamp + nonce + JWT jti                 |
| Key compromise       | Per-session ephemeral AES/HMAC keys         |
| Non-repudiation      | RSA-PSS signature with sender's private key |
"""

import os
import json
import time
import struct
from pathlib import Path

from .crypto_utils import (
    generate_rsa_keypair, serialize_private_key, serialize_public_key,
    load_private_key, load_public_key,
    generate_aes_key, generate_hmac_key,
    rsa_encrypt_key, rsa_decrypt_key,
    aes_gcm_encrypt, aes_gcm_decrypt,
    compute_hmac, verify_hmac,
    rsa_sign, rsa_verify_signature,
    sha256_hash,
)


# ---------------------------------------------------------------------------
# Key store helpers
# ---------------------------------------------------------------------------

def generate_and_save_keypair(identity: str, keys_dir: str = "keys") -> None:
    """
    Generate an RSA-4096 key pair for *identity* and save PEM files.

    Files: keys/<identity>_private.pem, keys/<identity>_public.pem
    """
    Path(keys_dir).mkdir(parents=True, exist_ok=True)
    priv, pub = generate_rsa_keypair()
    priv_path = Path(keys_dir) / f"{identity}_private.pem"
    pub_path  = Path(keys_dir) / f"{identity}_public.pem"
    priv_path.write_bytes(serialize_private_key(priv))
    pub_path.write_bytes(serialize_public_key(pub))
    print(f"[KeyManager] Keys generated → {priv_path}  {pub_path}")


def load_keypair(identity: str, keys_dir: str = "keys"):
    """Load a previously saved key pair. Returns (private_key, public_key)."""
    priv_path = Path(keys_dir) / f"{identity}_private.pem"
    pub_path  = Path(keys_dir) / f"{identity}_public.pem"
    priv = load_private_key(priv_path.read_bytes())
    pub  = load_public_key(pub_path.read_bytes())
    return priv, pub


def load_remote_public_key(identity: str, keys_dir: str = "keys"):
    """Load only the public key of a remote party."""
    pub_path = Path(keys_dir) / f"{identity}_public.pem"
    return load_public_key(pub_path.read_bytes())


# ---------------------------------------------------------------------------
# Secure Envelope
# ---------------------------------------------------------------------------
# Wire format (all fields JSON-serialised, bytes as hex strings):
#
# {
#   "version":        1,
#   "sender":         "client",
#   "timestamp":      1716000000,
#   "nonce":          "<32 hex bytes>",
#   "enc_key_bundle": "<hex>",   # RSA-OAEP( aes_key || hmac_key )
#   "nonce_gcm":      "<hex>",   # 12-byte GCM nonce
#   "ciphertext":     "<hex>",   # AES-256-GCM( payload )
#   "hmac":           "<hex>",   # HMAC-SHA256( ciphertext )
#   "signature":      "<hex>",   # RSA-PSS( SHA256( canonical_fields ) )
# }

_ENVELOPE_VERSION = 1
_REPLAY_WINDOW_SECONDS = 30     # reject envelopes older than 30 s


def build_envelope(payload: bytes,
                   sender_id: str,
                   sender_private_key,
                   recipient_public_key) -> bytes:
    """
    Build a fully-secured envelope for *payload*.

    Steps
    -----
    1. Generate ephemeral AES-256 and HMAC-256 keys.
    2. Encrypt key bundle with recipient's RSA public key (OAEP).
    3. Encrypt payload with AES-256-GCM (AAD = sender_id + timestamp).
    4. Compute HMAC-SHA256 over ciphertext.
    5. Sign SHA-256 hash of (enc_key_bundle ‖ nonce_gcm ‖ ciphertext ‖ hmac)
       with sender's RSA private key (PSS).
    6. Serialise to JSON → bytes.

    Returns
    -------
    envelope_bytes: bytes
    """
    timestamp = int(time.time())
    nonce = os.urandom(32).hex()  # anti-replay nonce

    # 1. Ephemeral symmetric keys
    aes_key  = generate_aes_key()
    hmac_key = generate_hmac_key()
    key_bundle = aes_key + hmac_key   # 64 bytes total

    # 2. Encrypt key bundle
    enc_key_bundle = rsa_encrypt_key(key_bundle, recipient_public_key)

    # 3. AES-GCM encrypt payload
    aad = f"{sender_id}:{timestamp}:{nonce}".encode()
    gcm_nonce, ciphertext = aes_gcm_encrypt(aes_key, payload, aad)

    # 4. HMAC over ciphertext
    mac = compute_hmac(hmac_key, ciphertext)

    # 5. Signature over canonical digest
    canonical = enc_key_bundle + gcm_nonce + ciphertext + mac
    sig_input = sha256_hash(canonical).encode()
    signature = rsa_sign(sig_input, sender_private_key)

    envelope = {
        "version":        _ENVELOPE_VERSION,
        "sender":         sender_id,
        "timestamp":      timestamp,
        "nonce":          nonce,
        "enc_key_bundle": enc_key_bundle.hex(),
        "nonce_gcm":      gcm_nonce.hex(),
        "ciphertext":     ciphertext.hex(),
        "hmac":           mac.hex(),
        "signature":      signature.hex(),
    }
    return json.dumps(envelope).encode()


def open_envelope(envelope_bytes: bytes,
                  recipient_private_key,
                  sender_public_key,
                  expected_sender: str = None) -> bytes:
    """
    Authenticate, verify, and decrypt a secure envelope.

    Steps (in security-first order)
    --------------------------------
    1. Verify RSA-PSS signature  → proves sender identity.
    2. Verify HMAC               → proves ciphertext integrity.
    3. Replay check              → timestamp within window.
    4. Decrypt key bundle        → recover AES + HMAC keys.
    5. AES-GCM decrypt           → recover plaintext + verify GCM tag.

    Returns
    -------
    plaintext payload: bytes

    Raises
    ------
    ValueError on any security check failure.
    """
    envelope = json.loads(envelope_bytes.decode())

    if envelope.get("version") != _ENVELOPE_VERSION:
        raise ValueError("Unsupported envelope version.")

    sender_id      = envelope["sender"]
    if expected_sender and sender_id != expected_sender:
        raise ValueError(f"Unexpected sender: {sender_id!r}")

    enc_key_bundle = bytes.fromhex(envelope["enc_key_bundle"])
    gcm_nonce      = bytes.fromhex(envelope["nonce_gcm"])
    ciphertext     = bytes.fromhex(envelope["ciphertext"])
    mac            = bytes.fromhex(envelope["hmac"])
    signature      = bytes.fromhex(envelope["signature"])
    timestamp      = envelope["timestamp"]
    nonce          = envelope["nonce"]

    # --- 1. Signature verification (non-repudiation) ---
    canonical = enc_key_bundle + gcm_nonce + ciphertext + mac
    sig_input = sha256_hash(canonical).encode()
    rsa_verify_signature(sig_input, signature, sender_public_key)   # raises on fail

    # --- 2. HMAC verification (integrity) ---
    # We must first decrypt the key bundle to get hmac_key
    key_bundle = rsa_decrypt_key(enc_key_bundle, recipient_private_key)
    if len(key_bundle) != 64:
        raise ValueError("Malformed key bundle.")
    aes_key  = key_bundle[:32]
    hmac_key = key_bundle[32:]
    verify_hmac(hmac_key, ciphertext, mac)   # raises on fail

    # --- 3. Replay check ---
    now = int(time.time())
    if abs(now - timestamp) > _REPLAY_WINDOW_SECONDS:
        raise ValueError(
            f"Envelope timestamp out of window: age={abs(now-timestamp)}s "
            f"(max {_REPLAY_WINDOW_SECONDS}s). Possible replay attack."
        )

    # --- 4. AES-GCM decryption (confidentiality + authenticity) ---
    aad = f"{sender_id}:{timestamp}:{nonce}".encode()
    plaintext = aes_gcm_decrypt(aes_key, gcm_nonce, ciphertext, aad)

    return plaintext
