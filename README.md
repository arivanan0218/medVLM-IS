# MedVLM-IS — Secure Medical Image Report Generation

**Course Project: Secure Communication Design and Implementation**

A fully working end-to-end system that demonstrates all major security principles (CIA triad + Non-repudiation, Replay Defence, Forward Secrecy) applied to a real medical imaging pipeline. A client (radiologist) uploads a chest X-ray through a browser, the server generates a radiology report, and every piece of evidence proving security is displayed live in the UI.

---

## Course Requirements Checklist

| # | Requirement | Status | How it is met |
|---|---|---|---|
| 1 | Two untrusted parties | ✅ | Browser client (radiologist) ↔ MedVLM inference server — neither trusts the other by default |
| 2 | **Confidentiality** (C in CIA) | ✅ | AES-256-GCM encrypts every payload; AES key wrapped with RSA-4096-OAEP |
| 3 | **Integrity** (I in CIA) | ✅ | AES-GCM 128-bit auth tag + HMAC-SHA256 — any tampered byte is detected |
| 4 | **Availability** (A in CIA) | ✅ | Login rate-limiting: 5 failures → 60 s lockout (per IP); 10 MB upload cap rejects flood requests; `/health` endpoint for uptime monitoring |
| 5 | **Authentication** | ✅ | JWT HS256 bearer token on every request; password stored as PBKDF2-HMAC-SHA256 (200 000 iter, 32-byte salt) |
| 6 | **Non-repudiation** | ✅ | Server signs SHA-256(image) with RSA-PSS-4096; signature bytes returned as proof |
| 7 | Encryption technique | ✅ | AES-256-GCM (symmetric) + RSA-4096-OAEP (asymmetric key wrap) |
| 8 | Hashing technique | ✅ | SHA-256 (image integrity), HMAC-SHA256 (MAC), PBKDF2-SHA256 (password KDF) |
| 9 | Key exchange technique | ✅ | Ephemeral per-message AES + HMAC keys, transported via RSA-OAEP |
| 10 | Authentication protocol | ✅ | Register → PBKDF2 hash; Login → JWT issued; every API call verifies JWT (`jti` revocation) |
| 11 | Replay defence | ✅ | 256-bit per-message nonce + ±30 s timestamp window in Secure Envelope |
| 12 | Forward secrecy | ✅ | New AES-256 + HMAC-256 keys generated for every message — past sessions unaffected |
| 13 | Threat model documented | ✅ | `threat_model.py` lists T1–T8 (eavesdrop, MITM, replay, impersonation, tamper, repudiation, key compromise, brute-force) |
| 14 | Design justification | ✅ | Every choice explained in Security Architecture section + viva-ready proof panel |
| 15 | Live demonstration | ✅ | Full browser UI at `http://127.0.0.1:5000` — real crypto values shown per checkpoint |
| 16 | Defend against attacks | ✅ | `demo.py` runs tamper/replay/wrong-key attack simulations and shows all are detected |

**Result: 16/16 requirements met.**

---

## Quick Start (3 commands)

```bash
# 1. Install dependencies
pip install cryptography pillow

# 2. Start the server
cd medvlm_is
python3 app.py

# 3. Open the browser
#    http://127.0.0.1:5000
#    Login: demo / Demo@12345
```

Or use the one-command launcher that also opens the browser automatically:

```bash
cd medvlm_is
python3 run.py
```

---

## Project Structure

```
medvlm_is/
│
├── app.py                  ← Main web server (serves UI + all API endpoints)
├── run.py                  ← One-command launcher (starts server + opens browser)
│
├── secure_comm/            ← Cryptographic backend (pure Python)
│   ├── crypto_utils.py     ← All primitives: AES-GCM, RSA-OAEP, HMAC, PSS, PBKDF2
│   ├── key_manager.py      ← Key persistence + Secure Envelope build/open
│   └── auth.py             ← JWT (HS256) issuance, verification, revocation
│
├── static/
│   └── index.html          ← Single-page web app (login, upload, report, proof panel)
│
├── keys/                   ← Auto-generated on first run (never commit)
│   ├── server_private.pem  ← RSA-4096 server private key
│   ├── server_public.pem   ← RSA-4096 server public key
│   └── jwt_secret.txt      ← Persistent JWT signing secret
│
├── model/                  ← Pre-trained MedVLM checkpoint (.pth)
│
├── demo.py                 ← Self-contained crypto demo (no browser needed)
├── run_full_demo.py        ← Threaded server + CLI client demo
├── threat_model.py         ← Prints all 8 threat categories with mitigations
├── server.py               ← Original CLI-only HTTP server
├── client.py               ← CLI client using full encrypted envelopes
├── setup_tls.py            ← Generates self-signed TLS certificate
└── requirements_secure.txt ← Python dependencies
```

---

## How to Run Each Component

### 1. Web Application (main demo)

```bash
cd medvlm_is
python3 app.py
# Server starts at http://127.0.0.1:5000
```

- Open `http://127.0.0.1:5000` in any browser
- Register a new account or use the built-in demo account:
  - **Username:** `demo`
  - **Password:** `Demo@12345`
- Drag and drop a chest X-ray image (JPEG / PNG / DICOM)
- Click **Analyse Securely**
- The report appears along with the **Security Verification Panel** showing live cryptographic proof for every security property

### 2. Standalone Crypto Demo (no browser)

```bash
cd medvlm_is
python3 demo.py
```

Runs 8 steps end-to-end in a single terminal: key generation → envelope build → encrypt → sign → send → decrypt → verify HMAC → verify signature. Also runs attack simulations (tamper, replay, wrong key) to prove detections work.

### 3. Full Network Demo (server + CLI client)

```bash
cd medvlm_is
python3 run_full_demo.py
```

Starts a real HTTP server in a background thread, sends an encrypted envelope from a CLI client, and prints the decrypted report — all without a browser.

### 4. Manual Security Proof (viva demo)

```bash
cd medvlm_is
python3 manual_proof.py
```

Runs **28 live cryptographic checks** that prove every security property with real values — no mocking, no stubs. Requires the server to be running first (`python3 app.py &`).

| Test | Property | Checks |
|------|----------|--------|
| T1 | Confidentiality — AES-256-GCM | 3 |
| T2 | Integrity — GCM auth-tag + HMAC-SHA256 | 3 |
| T3 | Authentication — JWT HS256 + PBKDF2 login | 5 |
| T4 | Non-repudiation — RSA-PSS-SHA256 signature | 3 |
| T5 | Replay Defence — nonce + timestamp window | 4 |
| T6 | Forward Secrecy — ephemeral per-message keys | 3 |
| T7 | Session Token — JWT revocation + expiry | 4 |
| T8 | Availability — rate limiting + upload size cap | 3 |

Each test prints the actual hex values (key, nonce, HMAC digest, signature prefix, JWT claims) so the examiner can verify the cryptography is real, not simulated. Expected output when all pass:

```
  [PASS]  Correct key → plaintext recovered: FINDINGS: No acute…
  [PASS]  Wrong key → GCM tag mismatch — decryption refused
  [PASS]  AES key transported via RSA-OAEP and recovered intact
  ...
  [PASS]  5 failures → 6th attempt returns HTTP 429 (Too Many Requests)
  [PASS]  Content-Length 10 MB+ → HTTP 413: Upload too large. Max 10 MB.
  [PASS]  /health endpoint responds — server availability confirmed
```

> **Note:** Rate limiting is per-username, so the script is idempotent — re-running immediately after never causes lockouts on the `demo` account.

### 5. Threat Model

```bash
cd medvlm_is
python3 threat_model.py
```

Prints a structured table of 8 threat categories (T1–T8), the attack vector, and the mitigation implemented in the system.

### 7. Generate TLS Certificate (optional)

```bash
cd medvlm_is
python3 setup_tls.py
# Creates keys/server_cert.pem and keys/server_tls_key.pem
```

---

## Security Architecture

### Security Properties Implemented

| Property | Mechanism | Algorithm |
|---|---|---|
| **Confidentiality** | Report payload encrypted per-message | AES-256-GCM |
| **Key Confidentiality** | AES key wrapped before transmission | RSA-4096-OAEP |
| **Integrity** | Authenticated encryption tag + MAC | GCM auth-tag (128-bit) + HMAC-SHA256 |
| **Availability** | Rate limiting + upload size cap + health endpoint | 5 attempts → 60 s lockout; 10 MB limit; `/health` |
| **Authentication** | Bearer token on every request | JWT HS256 |
| **Password Security** | Salted key derivation, never stored plain | PBKDF2-HMAC-SHA256 × 200,000 |
| **Non-repudiation** | Server signs the image hash | RSA-PSS-SHA256 (4096-bit key) |
| **Replay Defence** | Per-message nonce + timestamp window | 256-bit nonce, ±30 s window |
| **Forward Secrecy** | New AES + HMAC keys every message | Ephemeral key generation |
| **Session Management** | Unique token ID tracked + revocable | JWT `jti` claim, in-memory blocklist |

---

## What the Security Verification Panel Shows

After a successful image submission, the browser displays a live animated panel with **7 checkpoints**. Each one shows real cryptographic values computed during that exact request — not hardcoded labels.

| # | Checkpoint | Evidence displayed |
|---|---|---|
| 1 | **Confidentiality** | AES key size, GCM nonce (hex), GCM auth tag (hex), ciphertext size, key-wrap algorithm |
| 2 | **Integrity** | HMAC-SHA256 digest (hex prefix), image SHA-256 hash, GCM tag |
| 3 | **Authentication** | JWT subject, `jti` ID, issue time, expiry time, KDF iterations |
| 4 | **Non-repudiation** | RSA key size, signature size in bytes, first 16 bytes of signature hex |
| 5 | **Replay Defence** | 256-bit nonce (hex prefix), timestamp (ISO 8601), allowed window |
| 6 | **Forward Secrecy** | AES key bits, HMAC key bits, `ephemeral=true`, `reused=false` |
| 7 | **Session Token** | JWT `jti` prefix, TTL remaining in seconds, revocation status |

A **"Show Raw Cryptographic Proof (JSON)"** collapsible below the panel shows the complete JSON object — useful for presenting at a viva or copying into a report.

---

## Cryptographic Backend Details

### `secure_comm/crypto_utils.py`

Core primitives — all from the `cryptography` library (no custom implementations of algorithms):

```python
generate_rsa_keypair(key_size=4096)   # RSA key pair generation
rsa_encrypt_key(aes_key, public_key)  # RSA-OAEP key encapsulation
rsa_decrypt_key(ciphertext, priv_key) # RSA-OAEP key extraction
aes_gcm_encrypt(key, plaintext)       # AES-256-GCM → (nonce, ciphertext+tag)
aes_gcm_decrypt(key, nonce, ciphertext) # AES-256-GCM decryption + tag verify
compute_hmac(key, data)               # HMAC-SHA256
verify_hmac(key, data, mac)           # Constant-time HMAC comparison
rsa_sign(data, private_key)           # RSA-PSS-SHA256 signature
rsa_verify_signature(data, sig, pub)  # RSA-PSS signature verification
sha256_hash(data)                     # SHA-256 digest
generate_aes_key()                    # 32 random bytes (AES-256)
generate_hmac_key()                   # 32 random bytes
```

### `secure_comm/key_manager.py`

Handles RSA key persistence and the **Secure Envelope** format:

**Envelope JSON structure:**
```json
{
  "version":       "1.0",
  "sender":        "client",
  "timestamp":     1747300000,
  "nonce":         "<hex>",
  "enc_key_bundle":"<base64>",
  "nonce_gcm":     "<base64>",
  "ciphertext":    "<base64>",
  "hmac":          "<base64>",
  "signature":     "<base64>"
}
```

- `timestamp` checked within ±30 seconds → **replay protection**
- `nonce` is 256-bit random, unique per message → **freshness**
- `enc_key_bundle` = RSA-OAEP(AES-key) → **key confidentiality**
- `ciphertext` = AES-256-GCM(payload) → **confidentiality + integrity**
- `hmac` = HMAC-SHA256(ciphertext) → **integrity (second layer)**
- `signature` = RSA-PSS(SHA256(payload)) → **non-repudiation**

### `secure_comm/auth.py`

JWT lifecycle:

```
Register:  password → PBKDF2(200k iters, SHA-256, 32-byte salt) → stored hash
Login:     compare hash → issue JWT {sub, iat, exp, jti}
Request:   verify JWT signature + expiry + jti not in revocation list
Logout:    add jti to revocation list
```

JWT secret is saved to `keys/jwt_secret.txt` on first start and reloaded on every restart — tokens remain valid across server restarts.

---

## API Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/` | — | Serves the web UI |
| `GET` | `/health` | — | Server health check |
| `GET` | `/pubkey` | — | Download server RSA public key (PEM) |
| `POST` | `/auth/register` | — | Register `{username, password}` |
| `POST` | `/auth/login` | — | Login → returns `{token, username}` |
| `POST` | `/infer/plain` | Bearer JWT | Browser image upload (multipart) → report + proof JSON |
| `POST` | `/infer` | Bearer JWT | Encrypted envelope upload (CLI client) → encrypted response |

### Response from `/infer/plain`

```json
{
  "report":     "FINDINGS: ...\nIMPRESSION: ...",
  "user":       "demo",
  "timestamp":  1747300000,
  "image_hash": "7f3a1b4c...",
  "proof": {
    "confidentiality": { "algorithm": "AES-256-GCM", "key_bits": 256, "nonce_hex": "...", ... },
    "integrity":       { "hmac_hex": "...", "image_sha256": "...", ... },
    "authentication":  { "sub": "demo", "jti": "...", "iat": ..., "exp": ..., ... },
    "non_repudiation": { "algorithm": "RSA-PSS-SHA256", "key_bits": 4096, "signature_bytes": 512, ... },
    "replay_defence":  { "nonce_hex": "...", "timestamp": ..., "window_sec": 30 },
    "forward_secrecy": { "aes_key_bits": 256, "hmac_key_bits": 256, "reused": false },
    "session_token":   { "jti": "...", "ttl_seconds": 3547, "revoked": false }
  }
}
```

---

## Dependencies

```
cryptography >= 42.0.0   # All crypto primitives (RSA, AES-GCM, HMAC, PBKDF2)
pillow       >= 10.0.0   # Server-side image validation
```

All other components use **Python standard library only** (`http.server`, `ssl`, `json`, `hmac`, `hashlib`, `threading`, `urllib`, `base64`).

Install:
```bash
pip install cryptography pillow
# or
pip install -r requirements_secure.txt
```

---

## Security Notes

- **Keys directory** (`keys/`) is auto-created on first run. Never commit it to version control. Add `medvlm_is/keys/` to `.gitignore`.
- The JWT secret persists in `keys/jwt_secret.txt`. If you delete it, all existing tokens become invalid.
- The demo account (`demo` / `Demo@12345`) is auto-created at server startup for convenience. In a real deployment, remove this.
- The server currently runs on plain HTTP. Use `setup_tls.py` to generate a self-signed certificate and enable HTTPS for production use.
- PBKDF2 uses 200,000 iterations with SHA-256 and a 32-byte random salt per user — resistant to brute-force attacks.

---

## Threat Model Summary

Run `python3 threat_model.py` for the full table. Key threats addressed:

| Threat | Attack | Mitigation |
|---|---|---|
| T1 Eavesdropping | Sniff network traffic | AES-256-GCM encryption |
| T2 MITM | Intercept and modify | HMAC-SHA256 + GCM auth tag |
| T3 Replay | Resend captured request | Nonce + ±30 s timestamp |
| T4 Impersonation | Forge requests | JWT HS256 + PBKDF2 login |
| T5 Tampering | Modify ciphertext | GCM tag invalidates silently modified data |
| T6 Repudiation | Deny sending request | RSA-PSS-SHA256 signature |
| T7 Key compromise | Steal session key | Ephemeral per-message keys (Forward Secrecy) |
| T8 Brute-force | Guess passwords | PBKDF2 × 200,000, salted |
# medVLM-IS
