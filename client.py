"""
client.py
=========
MedVLM-IS Secure Client

Usage
-----
    python client.py --image path/to/xray.png \
                     --username alice \
                     --password "AliceSecurePass#2025" \
                     [--host 127.0.0.1] [--port 8443] [--tls]

What it does
------------
1. Fetches the server's public key (to encrypt the key bundle).
2. Authenticates with username/password → receives JWT.
3. Reads the medical image, builds a secure envelope:
     - RSA-OAEP encrypted AES+HMAC key bundle
     - AES-256-GCM encrypted image bytes
     - HMAC-SHA256 over ciphertext
     - RSA-PSS signature (client's private key → non-repudiation)
4. Sends the envelope to POST /infer with Bearer JWT.
5. Receives the encrypted report envelope, decrypts, and prints the report.
"""

import argparse
import getpass
import json
import logging
import os
import sys
import urllib.request
import urllib.error
import ssl
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))
sys.path.insert(0, str(_HERE))

from secure_comm.key_manager import (
    generate_and_save_keypair, load_keypair,
    build_envelope, open_envelope,
)
from secure_comm.crypto_utils import load_public_key, serialize_public_key

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [CLIENT] %(levelname)s  %(message)s",
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _make_ssl_context(tls: bool, verify: bool = False):
    if not tls:
        return None
    ctx = ssl.create_default_context()
    if not verify:
        # Demo: accept self-signed cert.  In production set verify=True.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(url: str, tls_ctx=None) -> bytes:
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, context=tls_ctx) as resp:
        return resp.read()


def http_post_json(url: str, payload: dict, headers: dict = None,
                   tls_ctx=None) -> dict:
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Content-Length", str(len(body)))
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, context=tls_ctx) as resp:
        return json.loads(resp.read())


def http_post_bytes(url: str, data: bytes, headers: dict = None,
                    tls_ctx=None) -> bytes:
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    req.add_header("Content-Length", str(len(data)))
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, context=tls_ctx) as resp:
        return resp.read()


# ---------------------------------------------------------------------------
# Client main
# ---------------------------------------------------------------------------

def run_client(image_path: str, username: str, password: str,
               host: str = "127.0.0.1", port: int = 8443,
               keys_dir: str = "keys", tls: bool = False):

    scheme = "https" if tls else "http"
    base_url = f"{scheme}://{host}:{port}"
    tls_ctx = _make_ssl_context(tls)

    # ---- 0. Ensure client key pair exists ----
    client_priv_path = Path(keys_dir) / f"{username}_private.pem"
    if not client_priv_path.exists():
        log.info("Client keys not found — generating RSA-4096 key pair for '%s' …", username)
        generate_and_save_keypair(username, keys_dir=keys_dir)

    client_priv, client_pub = load_keypair(username, keys_dir=keys_dir)
    log.info("Client RSA-4096 key loaded for '%s'.", username)

    # ---- 1. Fetch server public key ----
    log.info("Fetching server public key from %s/pubkey …", base_url)
    server_pub_pem = http_get(f"{base_url}/pubkey", tls_ctx=tls_ctx)
    # Cache it in keys/  so open_envelope can load it later
    (Path(keys_dir) / "server_public.pem").write_bytes(server_pub_pem)
    server_pub = load_public_key(server_pub_pem)
    log.info("Server public key retrieved and cached.")

    # ---- 2. Login → JWT ----
    log.info("Authenticating as '%s' …", username)
    resp = http_post_json(
        f"{base_url}/auth/login",
        {"username": username, "password": password},
        tls_ctx=tls_ctx,
    )
    token = resp.get("token")
    if not token:
        log.error("Login failed: %s", resp)
        sys.exit(1)
    log.info("JWT received (exp in ~1 h).")

    # ---- 3. Read image ----
    img_path = Path(image_path)
    if not img_path.exists():
        log.error("Image file not found: %s", image_path)
        sys.exit(1)
    image_bytes = img_path.read_bytes()
    log.info("Image loaded: %s (%d bytes)", img_path.name, len(image_bytes))

    # ---- 4. Build secure envelope ----
    log.info("Building secure envelope (RSA-OAEP + AES-256-GCM + HMAC + PSS) …")
    envelope = build_envelope(
        payload=image_bytes,
        sender_id=username,
        sender_private_key=client_priv,
        recipient_public_key=server_pub,
    )
    log.info("Envelope built: %d bytes", len(envelope))

    # ---- 5. Send to server ----
    log.info("Sending encrypted image to %s/infer …", base_url)
    try:
        response_envelope = http_post_bytes(
            f"{base_url}/infer",
            envelope,
            headers={"Authorization": f"Bearer {token}"},
            tls_ctx=tls_ctx,
        )
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        log.error("Server returned %d: %s", e.code, body)
        sys.exit(1)

    log.info("Encrypted response received: %d bytes", len(response_envelope))

    # ---- 6. Open response envelope ----
    log.info("Decrypting and verifying response envelope …")
    try:
        report_bytes = open_envelope(
            response_envelope,
            recipient_private_key=client_priv,
            sender_public_key=server_pub,
            expected_sender="server",
        )
    except Exception as e:
        log.error("Failed to open response envelope: %s", e)
        sys.exit(1)

    report = report_bytes.decode()
    print("\n" + "=" * 60)
    print("  RADIOLOGY REPORT (decrypted & verified)")
    print("=" * 60)
    print(report)
    print("=" * 60 + "\n")
    return report


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description="MedVLM-IS Secure Client")
    p.add_argument("--image",    required=True,  help="Path to chest X-ray image")
    p.add_argument("--username", required=True,  help="Registered username")
    p.add_argument("--password", default=None,   help="Password (prompted if omitted)")
    p.add_argument("--host",     default="127.0.0.1")
    p.add_argument("--port",     type=int, default=8443)
    p.add_argument("--keys-dir", default="keys")
    p.add_argument("--tls",      action="store_true", help="Use HTTPS")
    args = p.parse_args()

    password = args.password or getpass.getpass(f"Password for {args.username}: ")

    run_client(
        image_path=args.image,
        username=args.username,
        password=password,
        host=args.host,
        port=args.port,
        keys_dir=args.keys_dir,
        tls=args.tls,
    )


if __name__ == "__main__":
    main()
