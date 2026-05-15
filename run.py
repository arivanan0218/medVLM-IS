"""
run.py
======
One-command launcher for MedVLM-IS end-user web application.

    python3 run.py

Opens http://127.0.0.1:5000 in the default browser automatically.
Press Ctrl+C to stop.
"""

import sys
import os
import time
import threading
import webbrowser
import subprocess
from pathlib import Path

PORT = 5000
HOST = "127.0.0.1"

_HERE = Path(__file__).resolve().parent

def _check_dep():
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError:
        print("\n[ERROR] 'cryptography' package not found.")
        print("  Install it with:  pip3 install cryptography\n")
        sys.exit(1)

def _open_browser():
    time.sleep(1.2)  # Wait for server to start
    url = f"http://{HOST}:{PORT}"
    print(f"\n  Opening browser →  {url}\n")
    webbrowser.open(url)

def main():
    _check_dep()

    print("=" * 60)
    print("  MedVLM-IS  —  Secure Radiology Report System")
    print("=" * 60)
    print(f"\n  URL         : http://{HOST}:{PORT}")
    print(f"  Demo login  : demo / Demo@12345")
    print(f"  Keys dir    : {_HERE / 'keys'}")
    print(f"\n  Press Ctrl+C to stop.\n")

    # Open browser in background thread
    threading.Thread(target=_open_browser, daemon=True).start()

    # Launch app.py as the server
    app_path = _HERE / "app.py"
    os.execv(
        sys.executable,
        [sys.executable, str(app_path), "--host", HOST, "--port", str(PORT)]
    )

if __name__ == "__main__":
    main()
