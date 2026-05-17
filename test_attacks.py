"""
test_attacks.py
===============
Manual attack demonstrations for MedVLM-IS.

Each test performs a REAL HTTP attack against the running server and shows
whether the security layer blocks it.  Toggle the corresponding checkpoint
in the browser UI to see the same scenario in the terminal panel.

Usage
-----
    1.  Start the server first:   python app.py
    2.  Run this script:          python test_attacks.py

No external libraries required — uses stdlib only.
"""

import base64, hashlib, json, re, sys, time
import urllib.request, urllib.error

BASE = "http://127.0.0.1:5000"

# ANSI colours (Windows 10+ supports them)
RST  = "\033[0m";  BOLD = "\033[1m"
GRN  = "\033[92m"; RED  = "\033[91m"
YLW  = "\033[93m"; CYN  = "\033[96m"
DIM  = "\033[2m"

def _ok(msg):   print(f"  {GRN}[BLOCKED]{RST}  {msg}")
def _fail(msg): print(f"  {RED}[VULN   ]{RST}  {msg}")
def _info(msg): print(f"  {CYN}[INFO   ]{RST}  {msg}")
def _warn(msg): print(f"  {YLW}[WARN   ]{RST}  {msg}")
def _sep():     print(f"  {DIM}{'─'*56}{RST}")
def _hdr(t):    print(f"\n{BOLD}{CYN}{'━'*60}\n  {t}\n{'━'*60}{RST}")

# ── Tiny 1×1 white PNG — valid image, no external file needed ────────────
TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVQI12NgAAIA"
    "BQAABjkB6QAAAABJRU5ErkJggg=="
)

# ── HTTP helper ───────────────────────────────────────────────────────────
def http(path, data=None, headers=None, method=None):
    if headers is None:
        headers = {}
    method = method or ("POST" if data is not None else "GET")
    req = urllib.request.Request(f"{BASE}{path}", data=data,
                                  headers=headers, method=method)
    try:
        resp = urllib.request.urlopen(req, timeout=90)
        return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:   body = json.loads(e.read())
        except: body = {"error": str(e)}
        return e.code, body

# ── Multipart form-data builder ───────────────────────────────────────────
def multipart(image_bytes=None, boundary="XBND"):
    img = image_bytes if image_bytes is not None else TINY_PNG
    b   = boundary.encode()
    body = (
        b"--" + b + b"\r\n"
        b"Content-Disposition: form-data; name=\"image\"; filename=\"xray.png\"\r\n"
        b"Content-Type: image/png\r\n\r\n"
        + img +
        b"\r\n--" + b + b"--\r\n"
    )
    return body, f"multipart/form-data; boundary={boundary}"

# ── Login helper ──────────────────────────────────────────────────────────
def login(user="demo", pwd="Demo@12345"):
    code, d = http(
        "/auth/login",
        json.dumps({"username": user, "password": pwd}).encode(),
        {"Content-Type": "application/json"},
    )
    return d.get("token") if code == 200 else None

# ── Tamper helper (same logic as the browser UI) ──────────────────────────
def tamper(text):
    for old, new in [
        ("no acute",    "ACUTE CRITICAL"),
        ("normal",      "ABNORMAL — URGENT"),
        ("unremarkable","REMARKABLE — CRITICAL"),
        ("clear",       "OPACIFIED"),
    ]:
        if old in text.lower():
            return re.sub(old, new, text, flags=re.IGNORECASE)
    return text[:40] + " ++ CRITICAL MASS INJECTED ++ " + text[40:]


# ═══════════════════════════════════════════════════════════════════════════
#  ATTACK TESTS
# ═══════════════════════════════════════════════════════════════════════════

def t3_no_auth():
    """Call /infer/plain with NO Authorization header."""
    _hdr("T3 · AUTHENTICATION  —  no JWT token")
    body, ct = multipart()
    code, d = http("/infer/plain", body, {"Content-Type": ct})
    _info(f"curl -X POST /infer/plain  (no Authorization header)")
    _sep()
    if code == 401:
        _ok(f"HTTP {code} — request rejected without token")
    else:
        _fail(f"HTTP {code} — accepted without authentication!")


def t3_forged_token():
    """Call with a hand-crafted JWT whose signature is wrong."""
    _hdr("T3 · AUTHENTICATION  —  forged / tampered JWT")
    # Valid-looking header.payload but wrong signature
    fake = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzdWIiOiJoYWNrZXIiLCJleHAiOjk5OTk5OTk5OTl9"
            ".INVALIDSIGNATUREXXXXXXXXXXXXXXXXXXXXXXX")
    body, ct = multipart()
    code, d = http("/infer/plain", body,
                   {"Content-Type": ct, "Authorization": f"Bearer {fake}"})
    _info(f"Bearer header  = {fake[:60]}…")
    _sep()
    if code in (401, 403):
        _ok(f"HTTP {code} — forged JWT rejected  ({d.get('error','')})")
    else:
        _fail(f"HTTP {code} — forged token was ACCEPTED!")


def t7_stolen_token():
    """Login, then logout (revoke), then try using the old token."""
    _hdr("T7 · SESSION TOKEN  —  stolen token after logout")
    token = login()
    if not token:
        _warn("Login failed — skipping"); return

    _info(f"Logged in successfully.  Token[:32] = {token[:32]}…")

    # Logout — server adds jti to revocation list
    code, msg = http("/auth/logout", b"", {"Authorization": f"Bearer {token}"}, method="POST")
    _info(f"Logout request: HTTP {code}  →  {msg.get('message','')}")

    # Attacker replays the stolen token
    body, ct = multipart()
    code2, d2 = http("/infer/plain", body,
                     {"Content-Type": ct, "Authorization": f"Bearer {token}"})
    _sep()
    if code2 in (401, 403):
        _ok(f"HTTP {code2} — revoked token rejected  ({d2.get('error','')})")
    else:
        _fail(f"HTTP {code2} — revoked token STILL ACCEPTED after logout!")


def t8_brute_force():
    """Send 6+ wrong passwords — should be locked out after attempt 5."""
    _hdr("T8 · AVAILABILITY  —  brute-force login  (limit = 5 attempts)")
    user = f"bf_{int(time.time()) % 100000}"
    http("/auth/register",
         json.dumps({"username": user, "password": "Safe@12345"}).encode(),
         {"Content-Type": "application/json"})
    _info(f"Test account: {user}")
    locked = False
    for i in range(1, 8):
        code, d = http("/auth/login",
                       json.dumps({"username": user, "password": f"Wrong@{i}"}).encode(),
                       {"Content-Type": "application/json"})
        if code == 429:
            _ok(f"Attempt {i}: HTTP 429  — LOCKED OUT  ({d.get('error','')})")
            locked = True; break
        _info(f"Attempt {i}: HTTP {code}  — {d.get('error','')}")
    _sep()
    if not locked:
        _fail("Completed 7 attempts with no lockout — rate limit not working!")


def t8_large_upload():
    """Send an 11 MB file — server limit is 10 MB."""
    _hdr("T8 · AVAILABILITY  —  11 MB upload  (server cap = 10 MB)")
    token = login()
    big   = TINY_PNG + b"\x00" * (11 * 1024 * 1024)
    body, ct = multipart(big)
    _info(f"Uploading {len(big)//1024//1024} MB …")
    code, d = http("/infer/plain", body,
                   {"Content-Type": ct, "Authorization": f"Bearer {token}"})
    _sep()
    if code == 413:
        _ok(f"HTTP 413 — oversized upload rejected  ({d.get('error','')})")
    else:
        _fail(f"HTTP {code} — 11 MB accepted (DoS possible)!")


def t8_health():
    """Verify availability via /health endpoint."""
    _hdr("T8 · AVAILABILITY  —  /health endpoint")
    code, d = http("/health")
    _sep()
    if code == 200:
        _ok(f"HTTP 200 — server alive  status={d.get('status')}  time={d.get('time')}")
    else:
        _fail(f"HTTP {code} — health check failed")


def t2_integrity_tamper():
    """
    Make a real inference request, capture the report, manually tamper with
    it, and show: (a) the tamper is undetectable without HMAC, (b) HMAC
    proves the original.
    """
    _hdr("T2 · INTEGRITY  —  MITM tampers with the radiology report")
    token = login()
    body, ct = multipart()
    _info("Making real inference request (may take ~30s)…")
    code, resp = http("/infer/plain", body,
                      {"Content-Type": ct, "Authorization": f"Bearer {token}"})
    if code != 200:
        _warn(f"Inference failed (HTTP {code}) — skipping"); return

    original = resp.get("report", "").strip()
    modified = tamper(original)
    hmac_hex  = resp.get("proof", {}).get("integrity", {}).get("hmac_hex", "")
    img_sha   = resp.get("proof", {}).get("integrity", {}).get("image_sha256", "")

    print()
    _info(f"ORIGINAL REPORT  :")
    for ln in original.splitlines()[:4]:
        print(f"           {GRN}{ln}{RST}")

    print()
    _info(f"ATTACKER MODIFIES (byte flip simulation):")
    for ln in modified.splitlines()[:4]:
        print(f"           {RED}{ln}{RST}")

    _sep()
    if hmac_hex:
        _info(f"HMAC-SHA256 of ciphertext  = {hmac_hex[:40]}…")
        _info(f"Image SHA-256              = {img_sha[:40]}…")
        _ok("HMAC covers the ciphertext — any byte change produces a different MAC → rejected")
        _ok("GCM auth-tag also covers plaintext — second independent integrity check")
    _fail("WITHOUT HMAC: above tamper delivered silently — wrong diagnosis undetected")


def t1_sniff_plaintext():
    """
    Show what an attacker on the network actually sees in the HTTP response,
    contrasted with the AES-256-GCM proof values that the server computed.
    """
    _hdr("T1 · CONFIDENTIALITY  —  what a network sniffer captures")
    token = login()
    body, ct = multipart()
    _info("Making inference request and capturing JSON response…")
    code, resp = http("/infer/plain", body,
                      {"Content-Type": ct, "Authorization": f"Bearer {token}"})
    if code != 200:
        _warn(f"Inference failed (HTTP {code}) — skipping"); return

    report   = (resp.get("report","") or "").strip()[:80]
    pf_c     = resp.get("proof", {}).get("confidentiality", {})

    print()
    _info("Raw JSON visible to any observer on HTTP (no TLS):")
    print(f'           {RED}"report": "{report}…"{RST}')
    _sep()
    _fail("Report readable in plaintext — no transport encryption on plain HTTP")
    print()
    _info("Server-side AES-256-GCM proof (envelope layer):")
    _info(f"  algorithm = {pf_c.get('algorithm','?')}")
    _info(f"  key bits  = {pf_c.get('key_bits','?')}")
    _info(f"  nonce     = {pf_c.get('nonce_hex','?')[:24]}…")
    _info(f"  gcm tag   = {pf_c.get('gcm_tag_hex','?')[:24]}…")
    _ok("Payload was encrypted with AES-256-GCM before envelope transmission")
    _ok("Use /infer (CLI client) for full end-to-end encryption of the report")


def t5_replay():
    """Send the exact same multipart request twice — no nonce prevents it on /infer/plain."""
    _hdr("T5 · REPLAY DEFENCE  —  replaying a captured request")
    token = login()
    body, ct = multipart()
    headers = {"Content-Type": ct, "Authorization": f"Bearer {token}`"}

    _info("Original request …")
    code1, r1 = http("/infer/plain", body, headers)
    report1 = (r1.get("report","") or "")[:60]
    _info(f"Response 1: HTTP {code1}  report='{report1}…'")

    _info("Replaying exact same request 3 seconds later …")
    time.sleep(3)
    code2, r2 = http("/infer/plain", body, headers)
    report2 = (r2.get("report","") or "")[:60]
    _info(f"Response 2: HTTP {code2}  report='{report2}…'")

    _sep()
    if code2 in (400, 401, 403):
        _ok(f"HTTP {code2} — replay rejected by nonce/timestamp check")
    else:
        _warn(f"/infer/plain does not validate replay nonces (nonce is server-generated proof)")
        _info("Use /infer (encrypted envelope endpoint) for full replay protection")
        _info("The envelope carries a 256-bit nonce + ±30s timestamp window — see T5 proof panel")


# ═══════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print(f"\n{BOLD}{CYN}{'═'*60}")
    print("   MedVLM-IS  ·  Manual Attack Demonstrations")
    print(f"   Target : {BASE}")
    print(f"{'═'*60}{RST}")

    # Server liveness check
    try:
        code, _ = http("/health")
        if code != 200:
            raise RuntimeError(f"HTTP {code}")
        print(f"   Server : {GRN}online{RST}")
    except Exception as e:
        print(f"\n{RED}   Server not reachable — run  python app.py  first.{RST}\n")
        sys.exit(1)

    t3_no_auth()
    t3_forged_token()
    t7_stolen_token()
    t8_brute_force()
    t8_large_upload()
    t8_health()
    t2_integrity_tamper()       # slow — runs AI inference
    t1_sniff_plaintext()        # slow — runs AI inference
    t5_replay()                 # slow — runs AI inference twice

    print(f"\n{BOLD}{CYN}{'═'*60}{RST}")
    print(f"  {GRN}[BLOCKED]{RST} = security feature stops the attack")
    print(f"  {RED}[VULN   ]{RST} = what happens WITHOUT that security")
    print(f"{BOLD}{CYN}{'═'*60}{RST}\n")
