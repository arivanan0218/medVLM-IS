"""
app.py
======
MedVLM-IS  —  Unified End-User Web Application Server

Serves BOTH the browser UI (GET /) AND the secure API endpoints.
No external web framework required — stdlib only + cryptography.

Architecture
------------
Stateful concerns → singleton components (components/):
  KeyStore, UserStore, RateLimiter, NonceTracker, InferenceService

Security operations → singleton checkpoints (components/checkpoints/):
  T1Confidentiality   T2Integrity      T3Authentication
  T4NonRepudiation    T5ReplayDefence  T6ForwardSecrecy
  T7SessionToken      T8Availability

This file only handles: HTTP routing, request/response I/O, and
orchestrating the checkpoint chain.

Endpoints
---------
GET  /              → web UI
GET  /static/<f>    → static assets
GET  /pubkey        → server RSA public key (PEM)
GET  /health        → {"status":"ok"}
POST /auth/register → register user
POST /auth/login    → authenticate, receive JWT
POST /auth/logout   → revoke JWT (T7)
POST /infer         → encrypted-envelope (client.py)
POST /infer/plain   → browser multipart upload
POST /infer/stream  → browser SSE security pipeline

Run
---
    python app.py [--port 5000] [--keys-dir keys] [--tls]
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
from urllib.parse import urlparse

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))
sys.path.insert(0, str(_HERE))

# ── Singleton service layer ──────────────────────────────────────────────────
from components import (
    KeyStore,
    UserStore,
    RateLimiter,
    NonceTracker,
    InferenceService,
    multipart_parser,
)

# ── Security checkpoint singletons (T1–T8) ───────────────────────────────────
from components.checkpoints import (
    T1Confidentiality,
    T2Integrity,
    T3Authentication,
    T4NonRepudiation,
    T5ReplayDefence,
    T6ForwardSecrecy,
    T7SessionToken,
    T8Availability,
)

# ── Secure communication primitives ─────────────────────────────────────────
from secure_comm.key_manager import load_remote_public_key, build_envelope, open_envelope
from secure_comm.auth import verify_token, revoke_token
from secure_comm.crypto_utils import serialize_public_key

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [APP] %(levelname)s  %(message)s",
)
log = logging.getLogger(__name__)

_STATIC_DIR = Path(_HERE) / "static"


# ---------------------------------------------------------------------------
# T2 tamper simulation helper (demo only — not a security primitive)
# ---------------------------------------------------------------------------

def _tamper_report(report: str) -> str:
    """Simulate a MITM flipping bytes in a plaintext report (T2 demo)."""
    for old, new in [
        ("no acute",        "ACUTE CRITICAL"),
        ("normal",          "ABNORMAL"),
        ("unremarkable",    "REMARKABLE — CRITICAL"),
        ("clear",           "OPACIFIED"),
        ("stable",          "DETERIORATING"),
        ("no evidence",     "EVIDENCE OF CRITICAL FINDING"),
        ("within normal",   "OUTSIDE NORMAL"),
        ("no pneumothorax", "PNEUMOTHORAX PRESENT"),
        ("no pleural",      "PLEURAL EFFUSION PRESENT"),
    ]:
        if old.lower() in report.lower():
            return _re.sub(old, new, report, flags=_re.IGNORECASE)
    return report[:40] + " ++ CRITICAL MASS DETECTED ++ " + report[40:]


# ---------------------------------------------------------------------------
# Request Handler
# ---------------------------------------------------------------------------

class MedVLMHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        log.debug(fmt, *args)

    # ── routing ──────────────────────────────────────────────────────────

    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path in ("/", "/index.html"):
            self._serve_file(_STATIC_DIR / "index.html", "text/html")
        elif path.startswith("/static/"):
            self._serve_file(_STATIC_DIR / path[len("/static/"):])
        elif path == "/pubkey":
            self._handle_pubkey()
        elif path == "/health":
            self._json(200, {"status": "ok", "time": int(time.time())})
        else:
            self._json(404, {"error": "Not found."})

    def do_POST(self):
        routes = {
            "/auth/register": self._handle_register,
            "/auth/login":    self._handle_login,
            "/auth/logout":   self._handle_logout,
            "/infer":         self._handle_infer_encrypted,
            "/infer/plain":   self._handle_infer_plain,
            "/infer/stream":  self._handle_infer_stream,
        }
        handler = routes.get(urlparse(self.path).path)
        if handler:
            handler()
        else:
            self._json(404, {"error": "Not found."})

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    # ── auth endpoints ───────────────────────────────────────────────────

    def _handle_pubkey(self):
        pub_pem = serialize_public_key(KeyStore().private_key.public_key())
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
        username    = body.get("username", "").strip()
        password    = body.get("password", "")
        pub_pem_b64 = body.get("public_key")
        pub_pem = None
        if pub_pem_b64:
            try:
                pub_pem = base64.b64decode(pub_pem_b64)
            except Exception:
                self._json(400, {"error": "Invalid public_key encoding."})
                return
        try:
            UserStore().register(username, password, pub_pem, KeyStore().keys_dir)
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
        ip       = self.client_address[0]
        try:
            token = UserStore().login(username, password, ip)
        except ValueError as e:
            status = 429 if "Too many" in str(e) else 401
            self._json(status, {"error": str(e)})
            return
        self._json(200, {"token": token, "username": username})

    def _handle_logout(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            revoke_token(auth[7:])
        self._json(200, {"message": "Logged out — token revoked."})

    # ── inference: browser plain endpoint ───────────────────────────────

    def _handle_infer_plain(self):
        """
        Browser multipart upload → all checkpoints run → JSON proof response.
        All security features are always ON (no toggle in this path).
        Authentication: Bearer JWT (hard 401 if missing).
        """
        claims = self._require_auth()
        if claims is None:
            return

        image_bytes = self._read_image_upload()
        if image_bytes is None:
            return

        try:
            report = InferenceService().run(image_bytes)
        except Exception as e:
            log.error("Inference failed: %s", e)
            self._json(500, {"error": "Inference error."})
            return

        proof = self._build_proof(claims, image_bytes, report)
        log.info("Report generated for user '%s'", claims["sub"])
        self._json(200, {
            "report":     report,
            "user":       claims["sub"],
            "timestamp":  proof["authentication"]["iat"],
            "image_hash": proof["integrity"]["image_sha256"],
            "proof":      proof,
        })

    # ── inference: SSE streaming pipeline ───────────────────────────────

    def _handle_infer_stream(self):
        """
        SSE endpoint — interactive two-phase security demo.

        PHASE 1 (before inference): T3 · T7 · T6
        PHASE 2 (after  inference): T1 · T2 · T4 · T5 · T8

        Each checkpoint is an independent singleton from components/checkpoints/.
        The handler only does I/O and chains checkpoint outputs.
        """
        claims = self._try_auth()
        guest  = claims is None
        if guest:
            claims = {"sub": "anonymous", "jti": "", "iat": 0, "exp": 0}

        ct = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ct:
            self._json(400, {"error": "Expected multipart/form-data."})
            return

        length = int(self.headers.get("Content-Length", 0))
        if length > T8Availability().max_upload_bytes:
            mb = T8Availability().max_upload_bytes // (1024 * 1024)
            self._json(413, {"error": f"Upload too large. Max {mb} MB."})
            return
        raw_body = self.rfile.read(length)

        try:
            parts = multipart_parser.parse(raw_body, ct)
        except Exception as e:
            self._json(400, {"error": f"Multipart parse error: {e}"})
            return

        image_bytes = parts.get("image")
        if not image_bytes:
            self._json(400, {"error": "No 'image' field in form data."})
            return

        # Read per-checkpoint toggle states from form fields
        def tog(key): return (parts.get(key) or b"1").decode("utf-8", "replace").strip() == "1"
        t1_on = tog("t1"); t2_on = tog("t2"); t3_on = tog("t3")
        t4_on = tog("t4"); t5_on = tog("t5"); t6_on = tog("t6")
        t7_on = tog("t7"); t8_on = tog("t8")
        if guest:          # guest session: T3/T7 are inherently disabled
            t3_on = False
            t7_on = False

        # Validate inbound client nonce BEFORE opening SSE stream
        client_nonce   = (parts.get("x_nonce") or b"").decode("utf-8", errors="replace").strip()
        nonce_provided = bool(client_nonce)
        if nonce_provided and t5_on and not NonceTracker().check_and_record(client_nonce):
            self._json(400, {
                "error": "Replay attack detected — duplicate nonce rejected.",
                "nonce": client_nonce,
                "type":  "replay",
            })
            log.warning("Replay detected: nonce=%s user=%s", client_nonce, claims["sub"])
            return

        try:
            from PIL import Image
            img = Image.open(io.BytesIO(image_bytes))
            img.load()
            del img
        except Exception as err:
            self._json(400, {"error": f"Invalid image file: {err}"})
            return

        # Open SSE response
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

        now_ts      = int(time.time())
        img_hash    = hashlib.sha256(image_bytes).hexdigest()
        jwt_raw     = self.headers.get("Authorization", "Bearer ")[7:].split(".")
        jwt_payload = self._decode_jwt_payload(jwt_raw, claims)

        # ══════════════════════════════════════════════════════════════════
        #  PHASE 1 — validate the REQUEST (before AI inference)
        # ══════════════════════════════════════════════════════════════════

        t3 = T3Authentication()
        t3r = t3.run(t3_on, jwt_payload=jwt_payload, claims=claims, now_ts=now_ts)
        emit(t3.as_event(t3_on, t3r.proof))

        # When T3 is bypassed the pipeline continues (educational vulnerability demo).
        # Emit a dedicated breach event so the UI can show a clear warning and update
        # the Phase-0 pipeline nodes to "bypass" state.
        if not t3_on:
            emit({
                "type":    "breach",
                "checkpoint": 3,
                "message": "T3 AUTH BYPASSED — anonymous request proceeds through pipeline",
                "note":    "Pipeline continues to show what an attacker receives. "
                           "Re-enable T3 to enforce JWT HS256 identity verification.",
            })

        t7 = T7SessionToken()
        t7r = t7.run(t7_on, jwt_payload=jwt_payload, now_ts=now_ts)
        emit(t7.as_event(t7_on, t7r.proof))

        t6 = T6ForwardSecrecy()
        t6r = t6.run(t6_on)
        emit(t6.as_event(t6_on, t6r.proof))
        aes_key  = t6r.outputs["aes_key"]
        hmac_key = t6r.outputs["hmac_key"]

        emit({"type": "inferring"})

        # ══════════════════════════════════════════════════════════════════
        #  AI INFERENCE (may take 15–60 s on CPU)
        # ══════════════════════════════════════════════════════════════════
        try:
            report = InferenceService().run(image_bytes)
        except Exception as e:
            log.error("Inference failed: %s", e)
            emit({"type": "error", "message": "Inference error."})
            return

        original_line = (report.splitlines()[0] if report else "").strip()
        tampered_text = _tamper_report(original_line)

        log.info("Stream report for user '%s'", claims["sub"])
        emit({"type": "report",
              "report":     report,
              "user":       claims["sub"],
              "timestamp":  now_ts,
              "image_hash": img_hash,
              "attack": {
                  "original_line": original_line[:100],
                  "tampered_line": tampered_text[:100],
                  "original_hash": hashlib.sha256(original_line.encode()).hexdigest(),
                  "tampered_hash": hashlib.sha256(tampered_text.encode()).hexdigest(),
                  "hashes_match":  original_line == tampered_text,
              }})

        # ══════════════════════════════════════════════════════════════════
        #  PHASE 2 — secure the REPORT (after inference)
        # ══════════════════════════════════════════════════════════════════

        t1 = T1Confidentiality()
        t1r = t1.run(t1_on, aes_key=aes_key, report=report)
        emit(t1.as_event(t1_on, t1r.proof))
        gcm_nonce = t1r.outputs["gcm_nonce"]
        gcm_ct    = t1r.outputs["gcm_ct"]
        gcm_tag   = t1r.outputs["gcm_tag"]

        t2 = T2Integrity()
        t2r = t2.run(
            t2_on,
            hmac_key=hmac_key, aes_key=aes_key,
            gcm_nonce=gcm_nonce, gcm_ct=gcm_ct, gcm_tag=gcm_tag,
            report=report, t1_enabled=t1_on,
        )
        emit(t2.as_event(t2_on, t2r.proof))

        t4 = T4NonRepudiation()
        t4r = t4.run(t4_on, message=report.encode(), signed_over_label="SHA256(report_text)")
        emit(t4.as_event(t4_on, t4r.proof))

        t5 = T5ReplayDefence()
        t5r = t5.run(t5_on, client_nonce=client_nonce, nonce_provided=nonce_provided, now_ts=now_ts)
        emit(t5.as_event(t5_on, t5r.proof))

        t8 = T8Availability()
        t8r = t8.run(t8_on, image_size=len(image_bytes))
        emit(t8.as_event(t8_on, t8r.proof))

        emit({"type": "done"})

    # ── inference: encrypted-envelope endpoint (CLI client) ──────────────

    def _handle_infer_encrypted(self):
        """Accepts a fully-encrypted envelope from client.py; returns encrypted response."""
        claims = self._require_auth()
        if claims is None:
            return

        length = int(self.headers.get("Content-Length", 0))
        envelope_bytes = self.rfile.read(length)
        if not envelope_bytes:
            self._json(400, {"error": "Empty body."})
            return

        client_id = claims["sub"]
        keys_dir  = KeyStore().keys_dir
        try:
            pub_path = Path(keys_dir) / f"{client_id}_public.pem"
            if not pub_path.exists():
                self._json(400, {"error": "Client public key not registered."})
                return
            client_pub = load_remote_public_key(client_id, keys_dir=keys_dir)
            plaintext  = open_envelope(
                envelope_bytes,
                recipient_private_key=KeyStore().private_key,
                sender_public_key=client_pub,
                expected_sender=client_id,
            )
        except Exception as e:
            log.error("Envelope open failed: %s", e)
            self._json(400, {"error": f"Secure envelope error: {e}"})
            return

        try:
            report = InferenceService().run(plaintext)
        except Exception:
            self._json(500, {"error": "Inference error."})
            return

        try:
            client_pub = load_remote_public_key(client_id, keys_dir=keys_dir)
            resp_env   = build_envelope(
                report.encode(),
                sender_id="server",
                sender_private_key=KeyStore().private_key,
                recipient_public_key=client_pub,
            )
        except Exception:
            self._json(500, {"error": "Response encryption error."})
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(resp_env)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(resp_env)

    # ── private helpers ──────────────────────────────────────────────────

    def _require_auth(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._json(401, {"error": "Missing or invalid Authorization header."})
            return None
        try:
            return verify_token(auth[len("Bearer "):])
        except ValueError as e:
            self._json(403, {"error": str(e)})
            return None

    def _try_auth(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            return verify_token(auth[len("Bearer "):])
        except ValueError:
            return None

    def _read_json_body(self) -> dict | None:
        length = int(self.headers.get("Content-Length", 0))
        body   = self.rfile.read(length)
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            self._json(400, {"error": "Invalid JSON body."})
            return None

    def _read_image_upload(self) -> bytes | None:
        """Parse multipart, validate image; returns raw bytes or writes error."""
        ct = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ct:
            self._json(400, {"error": "Expected multipart/form-data."})
            return None
        length = int(self.headers.get("Content-Length", 0))
        if length > T8Availability().max_upload_bytes:
            mb = T8Availability().max_upload_bytes // (1024 * 1024)
            self._json(413, {"error": f"Upload too large. Max {mb} MB."})
            return None
        body = self.rfile.read(length)
        try:
            parts = multipart_parser.parse(body, ct)
        except Exception as e:
            self._json(400, {"error": f"Multipart parse error: {e}"})
            return None
        image_bytes = parts.get("image")
        if not image_bytes:
            self._json(400, {"error": "No 'image' field in form data."})
            return None
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(image_bytes))
            img.load()
            del img
        except Exception as err:
            log.warning("Image validation failed: %s", err)
            self._json(400, {"error": f"Invalid image file: {err}"})
            return None
        return image_bytes

    def _build_proof(self, claims: dict, image_bytes: bytes, report: str) -> dict:
        """
        Run all checkpoints (all enabled=True) and assemble the proof dict
        for /infer/plain JSON responses.
        """
        now_ts      = int(time.time())
        img_hash    = hashlib.sha256(image_bytes).hexdigest()
        jwt_raw     = self.headers.get("Authorization", "Bearer ")[7:].split(".")
        jwt_payload = self._decode_jwt_payload(jwt_raw, claims)

        # T6 first — produces keys consumed by T1 and T2
        t6r = T6ForwardSecrecy().run(True)
        aes_key  = t6r.outputs["aes_key"]
        hmac_key = t6r.outputs["hmac_key"]

        t1r = T1Confidentiality().run(True, aes_key=aes_key, report=report)
        gcm_nonce = t1r.outputs["gcm_nonce"]
        gcm_ct    = t1r.outputs["gcm_ct"]
        gcm_tag   = t1r.outputs["gcm_tag"]

        t2r = T2Integrity().run(
            True,
            hmac_key=hmac_key, aes_key=aes_key,
            gcm_nonce=gcm_nonce, gcm_ct=gcm_ct, gcm_tag=gcm_tag,
            report=report, t1_enabled=True,
            image_sha256=img_hash,       # plain endpoint includes image hash
        )
        t3r = T3Authentication().run(True, jwt_payload=jwt_payload, claims=claims, now_ts=now_ts)
        t4r = T4NonRepudiation().run(True, message=image_bytes, signed_over_label="SHA256(image_bytes)")
        t5r = T5ReplayDefence().run(True, client_nonce="", nonce_provided=False, now_ts=now_ts)
        t7r = T7SessionToken().run(True, jwt_payload=jwt_payload, now_ts=now_ts)
        t8r = T8Availability().run(True, image_size=len(image_bytes))

        return {
            "confidentiality": t1r.proof,
            "integrity":       t2r.proof,
            "authentication":  t3r.proof,
            "non_repudiation": t4r.proof,
            "replay_defence":  t5r.proof,
            "forward_secrecy": t6r.proof,
            "session_token":   t7r.proof,
            "availability":    t8r.proof,
        }

    @staticmethod
    def _decode_jwt_payload(jwt_parts: list, fallback: dict) -> dict:
        if len(jwt_parts) != 3:
            return fallback
        try:
            segment = jwt_parts[1] + "=" * (4 - len(jwt_parts[1]) % 4)
            return json.loads(base64.urlsafe_b64decode(segment))
        except Exception:
            return fallback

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
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")

    def _serve_file(self, path: Path, content_type: str = None):
        if not path.exists() or not path.is_file():
            self._json(404, {"error": "File not found."})
            return
        try:
            path.resolve().relative_to(_STATIC_DIR.resolve())
        except ValueError:
            self._json(403, {"error": "Forbidden."})
            return
        data = path.read_bytes()
        ct   = content_type or mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description="MedVLM-IS")
    p.add_argument("--host",     default="127.0.0.1")
    p.add_argument("--port",     type=int, default=5000)
    p.add_argument("--keys-dir", default="keys")
    p.add_argument("--tls",      action="store_true")
    args = p.parse_args()

    _STATIC_DIR.mkdir(parents=True, exist_ok=True)

    # Bootstrap singletons once
    KeyStore().initialize(args.keys_dir)
    if not UserStore().exists("demo"):
        UserStore().register("demo", "Demo@12345")

    server = HTTPServer((args.host, args.port), MedVLMHandler)

    if args.tls:
        import ssl
        cert = Path(args.keys_dir) / "server_cert.pem"
        key  = Path(args.keys_dir) / "server_tls_key.pem"
        if not cert.exists():
            log.warning("TLS cert not found — run `python setup_tls.py` first.")
            sys.exit(1)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    else:
        scheme = "http"

    log.info("MedVLM-IS running at  %s://%s:%d", scheme, args.host, args.port)
    log.info("Demo account  →  username: demo  |  password: Demo@12345")
    server.serve_forever()


if __name__ == "__main__":
    main()
