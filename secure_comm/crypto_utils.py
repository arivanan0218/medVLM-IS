"""
crypto_utils.py
================
Cryptographic utility functions for the MedVLM Secure Communication system.

Provides:
  - RSA-4096 key pair generation & serialisation
  - RSA-OAEP encryption / decryption  (key encapsulation)
  - AES-256-GCM symmetric encryption / decryption  (payload)
  - HMAC-SHA256 computation & verification
  - RSA-PSS digital signature / verification
  - Secure random key / nonce generation

Security choices rationale
--------------------------
* RSA-4096 + OAEP(SHA-256): strong asymmetric KEM; OAEP padding prevents
  chosen-ciphertext attacks (CCA2 secure).
* AES-256-GCM: authenticated encryption providing confidentiality AND
  integrity in a single primitive; 96-bit nonce per NIST SP 800-38D.
* HMAC-SHA256: additional MAC layer over the full message envelope.
* RSA-PSS: probabilistic signature scheme; prevents existential forgery
  (non-repudiation property).
"""

import os
import hmac as _hmac
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization, hmac as hazmat_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
AES_KEY_BYTES = 32          # AES-256
GCM_NONCE_BYTES = 12        # 96-bit nonce (NIST recommended)
HMAC_KEY_BYTES = 32         # HMAC-SHA256 key
RSA_KEY_BITS = 4096


# ---------------------------------------------------------------------------
# Secure random helpers
# ---------------------------------------------------------------------------

def generate_aes_key() -> bytes:
    """Generate a cryptographically secure 256-bit AES key."""
    return os.urandom(AES_KEY_BYTES)


def generate_hmac_key() -> bytes:
    """Generate a cryptographically secure 256-bit HMAC key."""
    return os.urandom(HMAC_KEY_BYTES)


def generate_nonce() -> bytes:
    """Generate a 96-bit nonce for AES-GCM."""
    return os.urandom(GCM_NONCE_BYTES)


# ---------------------------------------------------------------------------
# RSA key management
# ---------------------------------------------------------------------------

def generate_rsa_keypair():
    """
    Generate an RSA-4096 key pair.

    Returns
    -------
    private_key : RSAPrivateKey
    public_key  : RSAPublicKey
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=RSA_KEY_BITS,
        backend=default_backend(),
    )
    return private_key, private_key.public_key()


def serialize_private_key(private_key, password: bytes = None) -> bytes:
    """Serialise a private key to PEM (encrypted with password if provided)."""
    enc = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=enc,
    )


def serialize_public_key(public_key) -> bytes:
    """Serialise a public key to PEM."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem_bytes: bytes, password: bytes = None):
    """Load a private key from PEM bytes."""
    return serialization.load_pem_private_key(pem_bytes, password=password,
                                              backend=default_backend())


def load_public_key(pem_bytes: bytes):
    """Load a public key from PEM bytes."""
    return serialization.load_pem_public_key(pem_bytes, backend=default_backend())


# ---------------------------------------------------------------------------
# RSA-OAEP key encapsulation
# ---------------------------------------------------------------------------

def rsa_encrypt_key(symmetric_key: bytes, recipient_public_key) -> bytes:
    """
    Encrypt a symmetric key with the recipient's RSA public key using OAEP.

    Parameters
    ----------
    symmetric_key       : raw bytes of the AES/HMAC key bundle
    recipient_public_key: RSAPublicKey

    Returns
    -------
    ciphertext: bytes
    """
    return recipient_public_key.encrypt(
        symmetric_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt_key(ciphertext: bytes, private_key) -> bytes:
    """
    Decrypt a symmetric key bundle with the holder's RSA private key.

    Returns
    -------
    plaintext symmetric key: bytes
    """
    return private_key.decrypt(
        ciphertext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ---------------------------------------------------------------------------
# AES-256-GCM authenticated encryption
# ---------------------------------------------------------------------------

def aes_gcm_encrypt(key: bytes, plaintext: bytes,
                    associated_data: bytes = None) -> tuple[bytes, bytes]:
    """
    Encrypt *plaintext* with AES-256-GCM.

    Parameters
    ----------
    key             : 32-byte AES key
    plaintext       : bytes to encrypt
    associated_data : optional AAD (e.g., request metadata); authenticated but
                      not encrypted — provides binding to context.

    Returns
    -------
    nonce      : 12-byte nonce
    ciphertext : encrypted bytes with 16-byte GCM tag appended
    """
    nonce = generate_nonce()
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                    associated_data: bytes = None) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext and verify authenticity.

    Raises cryptography.exceptions.InvalidTag on tampered ciphertext.
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data)


# ---------------------------------------------------------------------------
# HMAC-SHA256
# ---------------------------------------------------------------------------

def compute_hmac(key: bytes, message: bytes) -> bytes:
    """Compute HMAC-SHA256 over *message* using *key*."""
    h = hazmat_hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
    h.update(message)
    return h.finalize()


def verify_hmac(key: bytes, message: bytes, expected_mac: bytes) -> bool:
    """
    Constant-time HMAC verification.

    Returns True if valid; raises ValueError on mismatch.
    """
    computed = compute_hmac(key, message)
    if not _hmac.compare_digest(computed, expected_mac):
        raise ValueError("HMAC verification failed: message integrity compromised.")
    return True


# ---------------------------------------------------------------------------
# RSA-PSS Digital Signatures  (non-repudiation)
# ---------------------------------------------------------------------------

def rsa_sign(message: bytes, private_key) -> bytes:
    """
    Sign *message* with an RSA private key using PSS padding (SHA-256).

    Returns the signature bytes.
    """
    return private_key.sign(
        message,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_verify_signature(message: bytes, signature: bytes, public_key) -> bool:
    """
    Verify an RSA-PSS signature.

    Returns True on success; raises cryptography.exceptions.InvalidSignature
    on failure.
    """
    from cryptography.exceptions import InvalidSignature
    try:
        public_key.verify(
            signature,
            message,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        raise ValueError("Digital signature verification failed: non-repudiation check failed.")


# ---------------------------------------------------------------------------
# Utility: SHA-256 hash of arbitrary data
# ---------------------------------------------------------------------------

def sha256_hash(data: bytes) -> str:
    """Return hex-encoded SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()
