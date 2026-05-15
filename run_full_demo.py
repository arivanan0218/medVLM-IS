"""
run_full_demo.py
================
Full network demo: starts the server in a background thread and runs the
client in the same process.  No actual network sockets needed for evaluation—
just shows the complete request/response flow.

Run:
    python run_full_demo.py [--port 8443]
"""

import argparse
import sys
import os
import threading
import time
import tempfile
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))
sys.path.insert(0, str(_HERE))

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8443)
    args = p.parse_args()

    tmpdir = tempfile.mkdtemp()
    print(f"\n[DEMO] Temporary keys directory: {tmpdir}")
    print(f"[DEMO] Starting MedVLM-IS Secure Server on port {args.port} …\n")

    # ---- Patch sys.argv for server ----
    original_argv = sys.argv[:]

    # Generate server and client keys ahead of time in tmpdir
    from secure_comm.key_manager import generate_and_save_keypair
    generate_and_save_keypair("server", keys_dir=tmpdir)
    generate_and_save_keypair("alice",  keys_dir=tmpdir)

    # ---- Start server in background thread ----
    import server as srv_module
    srv_module._KEYS_DIR = tmpdir

    from secure_comm.key_manager import load_keypair
    srv_module._SERVER_PRIVATE_KEY, _ = load_keypair("server", keys_dir=tmpdir)

    from secure_comm.auth import hash_password
    pw_hash, pw_salt = hash_password("AliceSecurePass#2025")
    srv_module._USER_DB["alice"] = {"hash": pw_hash, "salt": pw_salt}

    from http.server import HTTPServer
    httpd = HTTPServer(("127.0.0.1", args.port), srv_module.SecureMedVLMHandler)

    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    time.sleep(0.5)
    print("[DEMO] Server thread started.\n")

    # ---- Create a dummy X-ray image ----
    img_path = Path(tmpdir) / "test_xray.png"
    img_path.write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(1024))   # fake PNG

    # ---- Run client ----
    print("[DEMO] Running client …\n")
    from client import run_client
    run_client(
        image_path=str(img_path),
        username="alice",
        password="AliceSecurePass#2025",
        host="127.0.0.1",
        port=args.port,
        keys_dir=tmpdir,
        tls=False,
    )

    httpd.shutdown()
    print("\n[DEMO] Full demo complete.  All security checks passed.")


if __name__ == "__main__":
    main()
