# MedVLM-IS — Secure Communication System

> **Course Project**: Secure Communication Design and Implementation  
> **Application**: Secure Medical Image Report Generation (aligned with MedVLM FYP)

---

## Overview

This project implements a **secure end-to-end communication channel** between an untrusted client (radiologist workstation) and an untrusted server (MedVLM inference backend).  The system transmits chest X-ray images and receives AI-generated radiology reports with full cryptographic protection.

```
┌─────────────────┐         Encrypted Secure Channel          ┌──────────────────────┐
│   Alice         │  ──── RSA-OAEP + AES-256-GCM + HMAC ───► │   MedVLM-IS Server   │
│  (Client)       │  ◄─── Signed & Encrypted Report  ──────── │   (Inference)        │
└─────────────────┘                                            └──────────────────────┘
```

---

## Security Properties Achieved

| Property | Mechanism |
|---|---|
| **Confidentiality** | AES-256-GCM payload encryption; RSA-OAEP key encapsulation; TLS transport |
| **Integrity** | AES-256-GCM authentication tag (128-bit) + HMAC-SHA256 |
| **Authentication** | JWT (HS256) bearer tokens; PBKDF2-HMAC-SHA256 password storage |
| **Non-repudiation** | RSA-PSS digital signatures on every message (client & server) |
| **Replay defence** | 30-second timestamp window + 256-bit random nonce + JWT `jti` revocation |
| **Forward secrecy** | Ephemeral per-message AES-256 and HMAC-256 keys |
| **Transport security** | Optional HTTPS/TLS with self-signed or CA certificate |

---

## Project Structure

```
medvlm_is/
├── secure_comm/
│   ├── __init__.py
│   ├── crypto_utils.py     # RSA-4096, AES-256-GCM, HMAC-SHA256, RSA-PSS
│   ├── key_manager.py      # Key persistence + Secure Envelope build/open
│   └── auth.py             # JWT (HS256) + PBKDF2 password hashing
├── server.py               # HTTP inference server with security gates
├── client.py               # Secure client (encrypt image, send, decrypt report)
├── demo.py                 # Self-contained single-process cryptographic demo
├── run_full_demo.py        # Full network demo (server thread + client)
├── setup_tls.py            # Generate self-signed TLS certificate
├── threat_model.py         # Structured threat model printout
├── requirements_secure.txt
└── model/                  # MedVLM model checkpoint (pre-existing)
```

---

## Quick Start

### 1. Install dependency
```bash
pip install cryptography
```

### 2. Run the cryptographic demo (no network, no model needed)
```bash
cd medvlm_is
python demo.py
```

### 3. Run the full network demo (server + client in one command)
```bash
python run_full_demo.py
```

### 4. Run server and client separately

**Terminal A — server:**
```bash
python server.py --host 127.0.0.1 --port 8443 --keys-dir keys
```

**Terminal B — client:**
```bash
python client.py --image path/to/xray.png \
                 --username alice \
                 --password "AliceSecurePass#2025" \
                 --port 8443 --keys-dir keys
```

### 5. Enable TLS (HTTPS)
```bash
python setup_tls.py --keys-dir keys
python server.py --tls --keys-dir keys
python client.py --image xray.png --username alice --password "..." --tls
```

### 6. View threat model
```bash
python threat_model.py
```

---

## Secure Envelope Wire Format

```
{
  "version":        1,
  "sender":         "alice",
  "timestamp":      1716000000,          ← replay defence
  "nonce":          "<64 hex chars>",    ← 256-bit random nonce
  "enc_key_bundle": "<RSA-OAEP( aes_key ‖ hmac_key )>",
  "nonce_gcm":      "<24 hex chars>",    ← 96-bit GCM nonce
  "ciphertext":     "<AES-256-GCM( payload )>",
  "hmac":           "<HMAC-SHA256( ciphertext )>",
  "signature":      "<RSA-PSS-SHA256( SHA256( canonical_fields ) )>"
}
```

On receipt the server:
1. Verifies RSA-PSS signature → **proves sender identity**
2. Decrypts key bundle with server's RSA private key
3. Verifies HMAC → **proves ciphertext integrity**
4. Checks timestamp within ±30 s → **blocks replay attacks**
5. AES-GCM decrypts → **recovers plaintext + verifies GCM tag**

---

## Authentication Flow

```
Client                              Server
  │                                   │
  │── POST /auth/login ──────────────►│  {username, password}
  │                                   │  PBKDF2-verify(password, stored_hash)
  │◄─ 200 {token: "<JWT>"} ───────────│  issue_token(sub=alice, role=client)
  │                                   │
  │── POST /infer ───────────────────►│  Authorization: Bearer <JWT>
  │   [encrypted envelope]            │  verify_token() → claims
  │                                   │  open_envelope() → image bytes
  │                                   │  run_inference(image) → report
  │◄─ 200 [encrypted report env.] ────│  build_envelope(report) → signed+encrypted
```

---

## Design Justifications

| Choice | Rationale |
|---|---|
| RSA-4096 | Future-proof key size; OAEP padding prevents CCA2 attacks |
| AES-256-GCM | AEAD — single primitive for confidentiality + integrity; NIST recommended |
| HMAC-SHA256 | Defense-in-depth second integrity layer independent of GCM |
| RSA-PSS | Probabilistic padding prevents existential forgery vs deterministic PKCS#1 |
| PBKDF2 (200 k iter) | Brute-force resistant password storage; NIST SP 800-132 |
| JWT (HS256) | Stateless authentication; standard for API security; expiry + jti revocation |
| Ephemeral session keys | Per-message AES/HMAC keys provide forward secrecy |
| TLS transport | Prevents passive traffic analysis even if application layer is studied |

---

## Attack Simulations (shown in demo.py)

| Attack | Result |
|---|---|
| Bit-flip ciphertext tampering | Detected by GCM tag / HMAC |
| Old timestamp replay | Rejected (outside 30-second window) |
| Wrong sender claim | Rejected (signature mismatch) |
| Eavesdrop (wrong decryption key) | RSA-OAEP decryption fails |
| Tampered JWT | HMAC-SHA256 signature mismatch |
| Revoked JWT | `jti` found in revocation list |
| Wrong password | PBKDF2 constant-time comparison fails |
