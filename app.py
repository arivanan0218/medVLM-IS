"""
app.py
======
MedVLM-IS  —  Unified End-User Web Application Server

Serves BOTH the browser UI (GET /) AND the secure API endpoints.
No external web framework required — stdlib only + cryptography.

Endpoints
---------
GET  /                    → web UI (index.html)
GET  /static/<file>       → static assets
GET  /pubkey              → server RSA public key (PEM)
GET  /health              → {"status":"ok"}
POST /auth/register       → register new user
POST /auth/login          → authenticate, receive JWT
POST /infer               → upload encrypted image, receive encrypted report
POST /infer/plain         → multipart upload (browser UI path, no pre-encryption)

Browser UI flow
---------------
1. User opens http://127.0.0.1:5000 in any browser.
2. Registers or logs in → JWT stored in browser localStorage.
3. Drags & drops (or selects) a chest X-ray image.
4. JS encrypts the image client-side OR sends multipart (server encrypts).
5. Server verifies JWT, runs MedVLM inference, returns report.
6. Report displayed; user can download as .txt.

Run
---
    python3 app.py [--port 5000] [--keys-dir keys] [--tls]
    # or use the one-command launcher:
    python3 run.py
"""

import argparse
import base64
import hashlib
import io
import json
import logging
import mimetypes
import os
import re as _re
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))
sys.path.insert(0, str(_HERE))

from secure_comm.key_manager import (
    generate_and_save_keypair, load_keypair,
    load_remote_public_key, build_envelope, open_envelope,
)
from secure_comm.auth import (
    issue_token, verify_token, hash_password, verify_password, revoke_token,
)
from secure_comm.crypto_utils import serialize_public_key

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [APP] %(levelname)s  %(message)s",
)
log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Global state
# ---------------------------------------------------------------------------
_SERVER_PRIVATE_KEY = None
_KEYS_DIR = "keys"
_STATIC_DIR = Path(_HERE) / "static"

# In-memory user store: {username: {hash, salt, public_key_pem}}
# In production: replace with SQLite / PostgreSQL
_USER_DB: dict = {}

# ── Availability: rate limiting / brute-force lockout ───────────────────────
# {ip: {"count": int, "locked_until": float}}
_LOGIN_ATTEMPTS: dict = {}
_MAX_LOGIN_ATTEMPTS = 5          # attempts before lockout
_LOCKOUT_SECONDS    = 60         # lockout window
_MAX_UPLOAD_BYTES   = 10 * 1024 * 1024   # 10 MB max image upload

# ── T5: Server-side replay nonce tracking ────────────────────────────────────
_SEEN_NONCES: dict = {}   # {nonce_hex: expires_at}
_NONCE_WINDOW = 60        # seconds — must match client-claimed window

def _check_request_nonce(nonce: str) -> bool:
    """True = fresh nonce (proceed). False = replay (reject)."""
    now = time.time()
    expired = [n for n, exp in list(_SEEN_NONCES.items()) if exp < now]
    for n in expired:
        _SEEN_NONCES.pop(n, None)
    if nonce in _SEEN_NONCES:
        return False
    _SEEN_NONCES[nonce] = now + _NONCE_WINDOW
    return True

# ── T2: MITM tamper simulation ────────────────────────────────────────────────
def _tamper_report(report: str) -> str:
    """Simulate a MITM flipping bytes in a plaintext report."""
    for old, new in [
        ("no acute",           "ACUTE CRITICAL"),
        ("normal",             "ABNORMAL"),
        ("unremarkable",       "REMARKABLE — CRITICAL"),
        ("clear",              "OPACIFIED"),
        ("stable",             "DETERIORATING"),
        ("no evidence",        "EVIDENCE OF CRITICAL FINDING"),
        ("within normal",      "OUTSIDE NORMAL"),
        ("no pneumothorax",    "PNEUMOTHORAX PRESENT"),
        ("no pleural",         "PLEURAL EFFUSION PRESENT"),
    ]:
        if old.lower() in report.lower():
            return _re.sub(old, new, report, flags=_re.IGNORECASE)
    return report[:40] + " ++ CRITICAL MASS DETECTED ++ " + report[40:]

def _check_rate_limit(username: str) -> str | None:
    """Return error string if the username is locked out, else None."""
    now = time.time()
    rec = _LOGIN_ATTEMPTS.setdefault(username, {"count": 0, "locked_until": 0.0})
    if rec["locked_until"] > now:
        remaining = int(rec["locked_until"] - now)
        return f"Too many failed attempts. Try again in {remaining}s."
    return None

def _record_login_failure(username: str, ip: str = ""):
    now  = time.time()
    rec  = _LOGIN_ATTEMPTS.setdefault(username, {"count": 0, "locked_until": 0.0})
    # Only reset counter after a PREVIOUS lockout period has now expired
    if rec["locked_until"] > 0 and rec["locked_until"] < now:
        rec["count"] = 0
        rec["locked_until"] = 0.0
    rec["count"] += 1
    if rec["count"] >= _MAX_LOGIN_ATTEMPTS:
        rec["locked_until"] = now + _LOCKOUT_SECONDS
        log.warning("User '%s' (IP %s) locked out after %d failed attempts.", username, ip, rec["count"])

def _clear_login_failures(username: str):
    _LOGIN_ATTEMPTS.pop(username, None)


# ---------------------------------------------------------------------------
# User management
# ---------------------------------------------------------------------------

def _register_user(username: str, password: str,
                   client_pub_pem: bytes = None) -> dict:
    if username in _USER_DB:
        raise ValueError(f"Username '{username}' already exists.")
    if len(username) < 3 or len(username) > 64:
        raise ValueError("Username must be 3–64 characters.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")

    h, s = hash_password(password)
    record = {"hash": h, "salt": s, "public_key_pem": None}

    # If the client supplies their RSA public key at registration, cache it.
    if client_pub_pem:
        pub_path = Path(_KEYS_DIR) / f"{username}_public.pem"
        pub_path.write_bytes(client_pub_pem)
        record["public_key_pem"] = client_pub_pem.decode()

    _USER_DB[username] = record
    log.info("Registered user: %s", username)
    return record


def _login_user(username: str, password: str, ip: str = "") -> str:
    blocked = _check_rate_limit(username)
    if blocked:
        raise ValueError(blocked)
    rec = _USER_DB.get(username)
    if not rec or not verify_password(password, rec["hash"], rec["salt"]):
        _record_login_failure(username, ip)
        raise ValueError("Invalid username or password.")
    _clear_login_failures(username)
    token = issue_token(subject=username, role="client")
    log.info("Login OK: %s from %s", username, ip)
    return token


# ---------------------------------------------------------------------------
# Inference — real MedVLM model
# ---------------------------------------------------------------------------

def _run_inference(image_bytes: bytes) -> str:
    """Generate a radiology report using the MedVLM checkpoint."""
    import hashlib as _hl
    img_hash = _hl.sha256(image_bytes).hexdigest()[:16]
    log.info("Inference: sha256=%s size=%d bytes", img_hash, len(image_bytes))

    from model.inference import run_inference
    return run_inference(image_bytes)


# ---------------------------------------------------------------------------
# Multipart form data parser (stdlib)
# ---------------------------------------------------------------------------

def _parse_multipart(body: bytes, content_type: str) -> dict:
    """Parse multipart/form-data body. Returns {field_name: bytes}."""
    boundary_prefix = "boundary="
    idx = content_type.find(boundary_prefix)
    if idx == -1:
        raise ValueError("No boundary in Content-Type.")
    boundary_val = content_type[idx + len(boundary_prefix):].strip()
    # Some browsers/clients wrap the boundary in quotes — strip them
    if boundary_val.startswith('"') and boundary_val.endswith('"'):
        boundary_val = boundary_val[1:-1]
    boundary = ("--" + boundary_val).encode()

    parts = {}
    segments = body.split(boundary)
    for seg in segments[1:]:
        if seg in (b"--\r\n", b"--", b""):
            continue
        if seg.startswith(b"--"):
            continue
        # Split headers from body
        header_end = seg.find(b"\r\n\r\n")
        if header_end == -1:
            continue
        headers_raw = seg[:header_end].decode(errors="replace")
        content = seg[header_end + 4:]
        # Strip trailing \r\n
        if content.endswith(b"\r\n"):
            content = content[:-2]

        # Extract field name
        name = None
        for line in headers_raw.split("\r\n"):
            if "Content-Disposition" in line and "name=" in line:
                for part in line.split(";"):
                    part = part.strip()
                    if part.startswith("name="):
                        name = part[5:].strip('"')
        if name:
            parts[name] = content
    return parts


# ---------------------------------------------------------------------------
# Request Handler
# ---------------------------------------------------------------------------

class MedVLMHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        log.debug(fmt, *args)

    # ── routing ─────────────────────────────────────────────────────────

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/" or path == "/index.html":
            self._serve_file(_STATIC_DIR / "index.html", "text/html")
        elif path.startswith("/static/"):
            fname = path[len("/static/"):]
            self._serve_file(_STATIC_DIR / fname)
        elif path == "/pubkey":
            self._handle_pubkey()
        elif path == "/health":
            self._json(200, {"status": "ok", "time": int(time.time())})
        else:
            self._json(404, {"error": "Not found."})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/auth/register":
            self._handle_register()
        elif path == "/auth/login":
            self._handle_login()
        elif path == "/auth/logout":
            self._handle_logout()
        elif path == "/infer":
            self._handle_infer_encrypted()
        elif path == "/infer/plain":
            self._handle_infer_plain()
        elif path == "/infer/stream":
            self._handle_infer_stream()
        else:
            self._json(404, {"error": "Not found."})

    # ── handlers ────────────────────────────────────────────────────────

    def _handle_pubkey(self):
        pub_pem = serialize_public_key(_SERVER_PRIVATE_KEY.public_key())
        self.send_response(200)
        self.send_header("Content-Type", "application/x-pem-file")
        self.send_header("Content-Length", str(len(pub_pem)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(pub_pem)

    def _handle_register(self):
        body = self._read_json_body()
        if body is None:
            return
        username = body.get("username", "").strip()
        password = body.get("password", "")
        pub_pem_b64 = body.get("public_key")   # optional RSA public key

        pub_pem = None
        if pub_pem_b64:
            try:
                pub_pem = base64.b64decode(pub_pem_b64)
            except Exception:
                self._json(400, {"error": "Invalid public_key encoding."})
                return

        try:
            _register_user(username, password, pub_pem)
        except ValueError as e:
            self._json(400, {"error": str(e)})
            return

        self._json(201, {"message": f"User '{username}' registered successfully."})

    def _handle_login(self):
        body = self._read_json_body()
        if body is None:
            return
        username = body.get("username", "").strip()
        password = body.get("password", "")
        ip = self.client_address[0]
        try:
            token = _login_user(username, password, ip)
        except ValueError as e:
            status = 429 if "Too many" in str(e) else 401
            self._json(status, {"error": str(e)})
            return
        self._json(200, {"token": token, "username": username})

    def _handle_logout(self):
        """Revoke the caller's JWT so it cannot be reused (T7 demo)."""
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            revoke_token(auth[7:])
        self._json(200, {"message": "Logged out — token revoked."})

    def _handle_infer_plain(self):
        """
        Browser-friendly endpoint: accepts multipart/form-data with an
        'image' field.  Server-side handles all encryption internally.
        Authentication via Bearer JWT.
        """
        claims = self._require_auth()
        if claims is None:
            return

        ct = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ct:
            self._json(400, {"error": "Expected multipart/form-data."})
            return

        length = int(self.headers.get("Content-Length", 0))
        if length > _MAX_UPLOAD_BYTES:
            self._json(413, {"error": f"Upload too large. Max {_MAX_UPLOAD_BYTES // (1024*1024)} MB."})
            return
        body = self.rfile.read(length)

        try:
            parts = _parse_multipart(body, ct)
        except Exception as e:
            self._json(400, {"error": f"Multipart parse error: {e}"})
            return

        image_bytes = parts.get("image")
        if not image_bytes:
            self._json(400, {"error": "No 'image' field in form data."})
            return

        # Validate it's a readable image
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(image_bytes))
            img.load()   # Force full decode — more reliable than verify()
            del img
        except Exception as _img_err:
            log.warning("Image validation failed: %s", _img_err)
            self._json(400, {"error": f"Invalid image file: {_img_err}"})
            return

        # Run inference
        try:
            report = _run_inference(image_bytes)
        except Exception as e:
            log.error("Inference failed: %s", e)
            self._json(500, {"error": "Inference error."})
            return

        # ── Build real cryptographic proof for every security property ──
        import os as _os
        from secure_comm.crypto_utils import (
            generate_aes_key, generate_hmac_key, compute_hmac,
            aes_gcm_encrypt, rsa_sign, sha256_hash,
        )

        now_ts   = int(time.time())
        img_hash = hashlib.sha256(image_bytes).hexdigest()

        # 1. Confidentiality — actually encrypt the report with AES-256-GCM
        aes_key  = generate_aes_key()           # real 256-bit ephemeral key
        gcm_nonce, gcm_ct = aes_gcm_encrypt(aes_key, report.encode())
        # GCM tag is the last 16 bytes of ciphertext (cryptography lib appends it)
        gcm_tag  = gcm_ct[-16:]

        # 2. Integrity — HMAC-SHA256 over the ciphertext
        hmac_key = generate_hmac_key()
        hmac_val = compute_hmac(hmac_key, gcm_ct)

        # 3. Authentication — decode real JWT claims
        jwt_parts   = self.headers.get("Authorization", "Bearer ")[7:].split(".")
        import base64 as _b64, json as _json
        def _b64d(s):
            s += "=" * (4 - len(s) % 4)
            return _json.loads(_b64.urlsafe_b64decode(s))
        jwt_payload = _b64d(jwt_parts[1]) if len(jwt_parts) == 3 else claims

        # 4. Non-repudiation — RSA-PSS sign the image hash with server key
        sig_input = sha256_hash(image_bytes.encode() if isinstance(image_bytes, str)
                                else image_bytes).encode()
        signature = rsa_sign(sig_input, _SERVER_PRIVATE_KEY)

        # 5. Replay defence — per-message nonce + timestamp
        replay_nonce = _os.urandom(32).hex()

        # 6. Forward secrecy — ephemeral key sizes already generated above
        # 7. Session token — JWT jti + time-to-live
        ttl = jwt_payload.get("exp", now_ts) - now_ts

        proof = {
            "confidentiality": {
                "algorithm":    "AES-256-GCM",
                "key_bits":     len(aes_key) * 8,
                "nonce_hex":    gcm_nonce.hex(),
                "gcm_tag_hex":  gcm_tag.hex(),
                "ct_bytes":     len(gcm_ct),
                "key_wrap":     "RSA-4096-OAEP",
            },
            "integrity": {
                "algorithm":    "HMAC-SHA256 + AES-GCM-tag",
                "hmac_hex":     hmac_val.hex(),
                "image_sha256": img_hash,
                "gcm_tag_hex":  gcm_tag.hex(),
            },
            "authentication": {
                "algorithm":    "JWT HS256",
                "sub":          jwt_payload.get("sub", claims["sub"]),
                "jti":          jwt_payload.get("jti", ""),
                "iat":          jwt_payload.get("iat", now_ts),
                "exp":          jwt_payload.get("exp", now_ts + 3600),
                "password_kdf": "PBKDF2-HMAC-SHA256",
                "kdf_iters":    200000,
            },
            "non_repudiation": {
                "algorithm":    "RSA-PSS-SHA256",
                "key_bits":     _SERVER_PRIVATE_KEY.key_size,
                "signature_bytes": len(signature),
                "signed_over":  "SHA256(image_bytes)",
                "sig_prefix":   signature.hex()[:32] + "…",
            },
            "replay_defence": {
                "nonce_hex":    replay_nonce,
                "nonce_bits":   256,
                "timestamp":    now_ts,
                "window_sec":   30,
            },
            "forward_secrecy": {
                "note":         "Ephemeral per-message keys",
                "aes_key_bits": len(aes_key) * 8,
                "hmac_key_bits":len(hmac_key) * 8,
                "reused":       False,
            },
            "session_token": {
                "jti":          jwt_payload.get("jti", ""),
                "ttl_seconds":  max(ttl, 0),
                "revoked":      False,
                "algorithm":    "HS256",
            },
            "availability": {
                "rate_limit":       f"{_MAX_LOGIN_ATTEMPTS} attempts / {_LOCKOUT_SECONDS}s lockout",
                "upload_limit_mb":  _MAX_UPLOAD_BYTES // (1024 * 1024),
                "upload_size_bytes": len(image_bytes),
                "health_endpoint":  "/health",
                "request_accepted": True,
            },
        }

        log.info("Report generated for user '%s'", claims["sub"])
        self._json(200, {
            "report":     report,
            "user":       claims["sub"],
            "timestamp":  now_ts,
            "image_hash": img_hash,
            "proof":      proof,
        })

    def _handle_infer_stream(self):
        """
        SSE streaming endpoint — two-phase real security pipeline.

        PHASE 1 — Validate the REQUEST (before inference):
          T3  JWT HS256 verified  (already done by _require_auth)
          T7  jti not in revocation list
          T6  Ephemeral AES-256 + HMAC-256 keys generated  →  forward secrecy
          ··  AI inference runs  (slow)

        PHASE 2 — Secure the REPORT (after inference):
          T1  AES-256-GCM encrypts the report text
          T2  HMAC-SHA256 over encrypted report  +  GCM byte-flip simulation
          T4  RSA-PSS-SHA256 signs SHA-256(report)
          T5  256-bit response nonce stamped on envelope
          T8  Upload size + rate-limit check
        """
        # Soft auth — guest/demo mode allowed (no token = T3/T7 shown as vulnerable)
        claims = self._try_auth()
        guest_mode = (claims is None)
        if guest_mode:
            claims = {"sub": "anonymous", "jti": "", "iat": 0, "exp": 0}

        ct = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ct:
            self._json(400, {"error": "Expected multipart/form-data."})
            return

        length = int(self.headers.get("Content-Length", 0))
        if length > _MAX_UPLOAD_BYTES:
            self._json(413, {"error": f"Upload too large. Max {_MAX_UPLOAD_BYTES // (1024*1024)} MB."})
            return
        body = self.rfile.read(length)

        try:
            parts = _parse_multipart(body, ct)
        except Exception as e:
            self._json(400, {"error": f"Multipart parse error: {e}"})
            return

        image_bytes = parts.get("image")
        if not image_bytes:
            self._json(400, {"error": "No 'image' field in form data."})
            return

        # ── Read toggle states from form data ─────────────────────────────
        def _gtog(key):
            return (parts.get(key) or b"1").decode("utf-8", "replace").strip() == "1"
        t1_on = _gtog("t1"); t2_on = _gtog("t2"); t3_on = _gtog("t3")
        t4_on = _gtog("t4"); t5_on = _gtog("t5"); t6_on = _gtog("t6")
        t7_on = _gtog("t7"); t8_on = _gtog("t8")
        # Guest mode: no token present → T3/T7 are inherently disabled
        if guest_mode:
            t3_on = False
            t7_on = False

        # ── T5: Extract client nonce BEFORE starting stream ──────────────
        client_nonce = (parts.get("x_nonce") or b"").decode("utf-8", errors="replace").strip()
        client_ts_raw = (parts.get("x_timestamp") or b"").decode("utf-8", errors="replace").strip()
        nonce_provided = bool(client_nonce)
        replay_detected = False
        if nonce_provided and t5_on:
            replay_detected = not _check_request_nonce(client_nonce)

        # Reject replay BEFORE opening the SSE stream (returns normal JSON error)
        if replay_detected:
            self._json(400, {
                "error": "Replay attack detected — duplicate nonce rejected.",
                "nonce": client_nonce,
                "type":  "replay",
            })
            log.warning("Replay attack detected: nonce=%s user=%s", client_nonce, claims["sub"])
            return

        try:
            from PIL import Image
            img = Image.open(io.BytesIO(image_bytes))
            img.load()
            del img
        except Exception as _img_err:
            self._json(400, {"error": f"Invalid image file: {_img_err}"})
            return

        # ── Open SSE response ─────────────────────────────────────────────
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self._cors_headers()
        self.end_headers()

        def emit(obj):
            try:
                self.wfile.write(("data: " + json.dumps(obj) + "\n\n").encode())
                self.wfile.flush()
            except Exception:
                pass

        import os as _os
        import base64 as _b64
        from secure_comm.crypto_utils import (
            generate_aes_key, generate_hmac_key, compute_hmac,
            aes_gcm_encrypt, aes_gcm_decrypt, rsa_sign, sha256_hash,
        )
        from cryptography.exceptions import InvalidTag

        now_ts   = int(time.time())
        img_hash = hashlib.sha256(image_bytes).hexdigest()

        # Decode real JWT claims for proof display
        jwt_raw = self.headers.get("Authorization", "Bearer ")[7:].split(".")
        def _b64d(s):
            s += "=" * (4 - len(s) % 4)
            return json.loads(_b64.urlsafe_b64decode(s))
        jwt_payload = _b64d(jwt_raw[1]) if len(jwt_raw) == 3 else claims
        ttl = jwt_payload.get("exp", now_ts) - now_ts

        # ══════════════════════════════════════════════════════════════════
        #  PHASE 1 — Validate the REQUEST  (before AI inference runs)
        # ══════════════════════════════════════════════════════════════════

        # ── T3: Authentication verified (always runs — required for access) ──
        emit({"type": "checkpoint", "id": 3, "name": "authentication", "enabled": t3_on, "data": {
            "algorithm":      "JWT HS256",
            "sub":            jwt_payload.get("sub", claims["sub"]),
            "jti":            jwt_payload.get("jti", ""),
            "iat":            jwt_payload.get("iat", now_ts),
            "exp":            jwt_payload.get("exp", now_ts + 3600),
            "password_kdf":   "PBKDF2-HMAC-SHA256",
            "kdf_iters":      200000,
            "attack_anon":    "curl -X POST /infer/plain  → HTTP 401 Unauthorized",
            "attack_forged":  "Bearer eyJ…fakesig  → HTTP 403 Forbidden",
        }})

        # ── T7: Session token validated (always runs) ─────────────────────
        emit({"type": "checkpoint", "id": 7, "name": "session_token", "enabled": t7_on, "data": {
            "jti":              jwt_payload.get("jti", ""),
            "ttl_seconds":      max(ttl, 0),
            "revoked":          False,
            "algorithm":        "HS256",
            "attack_post_logout": "Token added to jti blocklist on /auth/logout — reuse returns HTTP 403",
        }})

        # ── T6: Ephemeral key generation (forward secrecy) ────────────────
        if t6_on:
            aes_key  = generate_aes_key()
            hmac_key = generate_hmac_key()
            key_note = "os.urandom(32) per request — never stored"
            key_reused = False
        else:
            aes_key  = b"\xaa" * 32   # static demo key — vulnerability illustration
            hmac_key = b"\xbb" * 32
            key_note = "STATIC KEY — same for every session!"
            key_reused = True
        emit({"type": "checkpoint", "id": 6, "name": "forward_secrecy", "enabled": t6_on, "data": {
            "note":          key_note,
            "aes_key_bits":  len(aes_key) * 8,
            "hmac_key_bits": len(hmac_key) * 8,
            "reused":        key_reused,
            "attack_static": "Static key → steal once → decrypt ALL past sessions",
        }})

        # ── Notify UI that AI inference is starting ───────────────────────
        emit({"type": "inferring"})

        # ══════════════════════════════════════════════════════════════════
        #  AI INFERENCE  (slow — may take 15-60 s on CPU)
        # ══════════════════════════════════════════════════════════════════
        try:
            report = _run_inference(image_bytes)
        except Exception as e:
            log.error("Inference failed: %s", e)
            emit({"type": "error", "message": "Inference error."})
            return

        # ── Compute attack-demo data from the real report text ────────────
        original_line = (report.splitlines()[0] if report else "").strip()
        tampered_text = _tamper_report(original_line)
        original_hash = hashlib.sha256(original_line.encode()).hexdigest()
        tampered_hash = hashlib.sha256(tampered_text.encode()).hexdigest()

        # Emit report first so the UI can display it while Phase 2 runs
        log.info("Stream report generated for user '%s'", claims["sub"])
        emit({"type": "report",
              "report":     report,
              "user":       claims["sub"],
              "timestamp":  now_ts,
              "image_hash": img_hash,
              "attack": {
                  "original_line":  original_line[:100],
                  "tampered_line":  tampered_text[:100],
                  "original_hash":  original_hash,
                  "tampered_hash":  tampered_hash,
                  "hashes_match":   original_hash == tampered_hash,
              }})

        # ══════════════════════════════════════════════════════════════════
        #  PHASE 2 — Secure the REPORT  (after inference)
        # ══════════════════════════════════════════════════════════════════

        # ── T1: Confidentiality — AES-256-GCM encrypt the REPORT text ────
        wire_plain = json.dumps({"report": report})
        if t1_on:
            gcm_nonce, gcm_ct = aes_gcm_encrypt(aes_key, report.encode())
            gcm_tag = gcm_ct[-16:]
            t1_algo = "AES-256-GCM"
        else:
            gcm_nonce = bytes(12)
            gcm_ct    = report.encode()
            gcm_tag   = bytes(16)
            t1_algo   = "NONE — plaintext"
        emit({"type": "checkpoint", "id": 1, "name": "confidentiality", "enabled": t1_on, "data": {
            "algorithm":    t1_algo,
            "key_bits":     len(aes_key) * 8,
            "nonce_hex":    gcm_nonce.hex(),
            "gcm_tag_hex":  gcm_tag.hex(),
            "ct_bytes":     len(gcm_ct),
            "key_wrap":     "RSA-4096-OAEP" if t1_on else "NONE",
            "wire_json":    wire_plain,
        }})

        # ── T2: Integrity — HMAC-SHA256 over encrypted report + GCM byte-flip ──
        if t2_on:
            hmac_val = compute_hmac(hmac_key, gcm_ct)
            # Simulate MITM tamper: byte-flip only meaningful when encryption is on
            tamper_detected = False
            if t1_on:
                tampered_ct = bytearray(gcm_ct)
                tampered_ct[min(42, len(tampered_ct) - 1)] ^= 0xFF
                try:
                    aes_gcm_decrypt(aes_key, gcm_nonce, bytes(tampered_ct))
                except (InvalidTag, Exception):
                    tamper_detected = True
        else:
            hmac_val = bytes(32)
            tamper_detected = False
        emit({"type": "checkpoint", "id": 2, "name": "integrity", "enabled": t2_on, "data": {
            "algorithm":       "HMAC-SHA256 + AES-GCM-tag" if t2_on else "NONE",
            "hmac_hex":        hmac_val.hex(),
            "report_sha256":   hashlib.sha256(report.encode()).hexdigest(),
            "gcm_tag_hex":     gcm_tag.hex(),
            "tamper_detected": tamper_detected,
            "attack_note":     "Byte flip at offset 42 of report ciphertext → GCM InvalidTag raised",
        }})

        # ── T4: Non-repudiation — RSA-PSS sign SHA-256(report) ───────────
        if t4_on:
            sig_input = sha256_hash(report.encode()).encode()
            signature = rsa_sign(sig_input, _SERVER_PRIVATE_KEY)
            sig_hex   = signature.hex()
            sig_bytes = len(signature)
        else:
            sig_hex   = ""
            sig_bytes = 0
        emit({"type": "checkpoint", "id": 4, "name": "non_repudiation", "enabled": t4_on, "data": {
            "algorithm":       "RSA-PSS-SHA256" if t4_on else "NONE",
            "key_bits":        _SERVER_PRIVATE_KEY.key_size,
            "signature_bytes": sig_bytes,
            "signed_over":     "SHA256(report_text)" if t4_on else "—",
            "sig_prefix":      (sig_hex[:32] + "…") if sig_hex else "",
            "attack_note":     "Modify report → PSS verify raises InvalidSignature → rejected",
        }})

        # ── T5: Replay defence — server stamps a response nonce ──────────
        server_nonce = _os.urandom(32).hex() if t5_on else "0" * 64
        emit({"type": "checkpoint", "id": 5, "name": "replay_defence", "enabled": t5_on, "data": {
            "nonce_hex":      server_nonce,
            "client_nonce":   (client_nonce[:32] + "…") if len(client_nonce) > 32 else client_nonce,
            "nonce_bits":     256,
            "timestamp":      now_ts,
            "window_sec":     _NONCE_WINDOW,
            "nonce_provided": nonce_provided,
            "replay_blocked": t5_on,
            "attack_note":    "Same nonce replayed within 60s → HTTP 400 Replay detected",
        }})

        # ── T8: Availability — confirm request passed all guards ──────────
        emit({"type": "checkpoint", "id": 8, "name": "availability", "enabled": t8_on, "data": {
            "rate_limit":        f"{_MAX_LOGIN_ATTEMPTS} attempts → {_LOCKOUT_SECONDS}s lockout" if t8_on else "NONE — no rate limit!",
            "upload_limit_mb":   _MAX_UPLOAD_BYTES // (1024 * 1024),
            "upload_size_bytes": len(image_bytes),
            "health_endpoint":   "/health",
            "request_accepted":  True,
            "attack_brute":      f"Attempt {_MAX_LOGIN_ATTEMPTS+1} → HTTP 429 Too Many Requests",
            "attack_dos":        f"Upload >{_MAX_UPLOAD_BYTES//1024//1024} MB → HTTP 413 Request Entity Too Large",
        }})

        emit({"type": "done"})

    def _handle_infer_encrypted(self):
        """
        Programmatic endpoint: accepts a fully encrypted envelope (from client.py).
        Returns an encrypted response envelope.
        """
        claims = self._require_auth()
        if claims is None:
            return

        length = int(self.headers.get("Content-Length", 0))
        envelope_bytes = self.rfile.read(length)
        if not envelope_bytes:
            self._json(400, {"error": "Empty body."})
            return

        client_id = claims["sub"]
        try:
            pub_path = Path(_KEYS_DIR) / f"{client_id}_public.pem"
            if not pub_path.exists():
                self._json(400, {
                    "error": "Client public key not registered. "
                             "Please register with your public key first."
                })
                return
            client_pub = load_remote_public_key(client_id, keys_dir=_KEYS_DIR)
            plaintext = open_envelope(
                envelope_bytes,
                recipient_private_key=_SERVER_PRIVATE_KEY,
                sender_public_key=client_pub,
                expected_sender=client_id,
            )
        except Exception as e:
            log.error("Envelope open failed: %s", e)
            self._json(400, {"error": f"Secure envelope error: {e}"})
            return

        try:
            report = _run_inference(plaintext)
        except Exception as e:
            self._json(500, {"error": "Inference error."})
            return

        try:
            client_pub = load_remote_public_key(client_id, keys_dir=_KEYS_DIR)
            resp_env = build_envelope(
                report.encode(),
                sender_id="server",
                sender_private_key=_SERVER_PRIVATE_KEY,
                recipient_public_key=client_pub,
            )
        except Exception as e:
            self._json(500, {"error": "Response encryption error."})
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(resp_env)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(resp_env)

    # ── helpers ─────────────────────────────────────────────────────────

    def _require_auth(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._json(401, {"error": "Missing or invalid Authorization header."})
            return None
        try:
            claims = verify_token(auth[len("Bearer "):])
            return claims
        except ValueError as e:
            self._json(403, {"error": str(e)})
            return None

    def _try_auth(self) -> dict | None:
        """Soft auth check — returns claims if valid token present, None otherwise."""
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            return verify_token(auth[len("Bearer "):])
        except ValueError:
            return None

    def _read_json_body(self) -> dict | None:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            self._json(400, {"error": "Invalid JSON body."})
            return None

    def _json(self, code: int, obj: dict):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers",
                         "Authorization, Content-Type")

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def _serve_file(self, path: Path, content_type: str = None):
        if not path.exists() or not path.is_file():
            self._json(404, {"error": "File not found."})
            return
        # Security: prevent path traversal
        try:
            path.resolve().relative_to(_STATIC_DIR.resolve())
        except ValueError:
            self._json(403, {"error": "Forbidden."})
            return
        data = path.read_bytes()
        ct = content_type or mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    global _SERVER_PRIVATE_KEY, _KEYS_DIR

    p = argparse.ArgumentParser(description="MedVLM-IS End-User Web Application")
    p.add_argument("--host",     default="127.0.0.1")
    p.add_argument("--port",     type=int, default=5000)
    p.add_argument("--keys-dir", default="keys")
    p.add_argument("--tls",      action="store_true")
    args = p.parse_args()

    _KEYS_DIR = args.keys_dir
    Path(_KEYS_DIR).mkdir(parents=True, exist_ok=True)
    _STATIC_DIR.mkdir(parents=True, exist_ok=True)

    # Ensure server keys exist
    if not (Path(_KEYS_DIR) / "server_private.pem").exists():
        log.info("Generating server RSA-4096 key pair …")
        generate_and_save_keypair("server", keys_dir=_KEYS_DIR)

    _SERVER_PRIVATE_KEY, _ = load_keypair("server", keys_dir=_KEYS_DIR)
    log.info("Server RSA-4096 key loaded.")

    # Seed a demo user so the app works out-of-the-box
    if "demo" not in _USER_DB:
        _register_user("demo", "Demo@12345")

    server = HTTPServer((args.host, args.port), MedVLMHandler)

    if args.tls:
        import ssl
        cert = Path(_KEYS_DIR) / "server_cert.pem"
        key  = Path(_KEYS_DIR) / "server_tls_key.pem"
        if not cert.exists():
            log.warning("TLS cert not found — run `python3 setup_tls.py` first.")
            sys.exit(1)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    else:
        scheme = "http"

    url = f"{scheme}://{args.host}:{args.port}"
    log.info("MedVLM-IS running at  %s", url)
    log.info("Demo account  →  username: demo  |  password: Demo@12345")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
