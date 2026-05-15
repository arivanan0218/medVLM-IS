"""
threat_model.py
===============
Prints a structured threat model analysis for the MedVLM-IS Secure
Communication system.  Useful as a presentation aid or viva reference.

Run:
    python threat_model.py
"""

THREATS = [
    {
        "id": "T1",
        "name": "Eavesdropping / Network Sniffing",
        "category": "Confidentiality",
        "description": (
            "An adversary on the network captures packets and reads the "
            "medical image or the generated report."
        ),
        "mitigation": (
            "AES-256-GCM encrypts the payload before it leaves the client. "
            "The symmetric key itself is wrapped with RSA-OAEP using the "
            "recipient's 4096-bit public key.  TLS (HTTPS) provides an "
            "additional transport layer encryption."
        ),
        "residual_risk": "Negligible — requires breaking AES-256 or RSA-4096.",
    },
    {
        "id": "T2",
        "name": "Message Tampering / Man-in-the-Middle",
        "category": "Integrity",
        "description": (
            "An attacker intercepts and modifies the ciphertext or any "
            "envelope field in transit."
        ),
        "mitigation": (
            "AES-GCM authentication tag (128-bit) detects any modification "
            "to the ciphertext.  An additional HMAC-SHA256 computed over "
            "the ciphertext provides a second integrity check.  "
            "RSA-PSS signature over the canonical envelope hash ensures "
            "any structural modification is caught."
        ),
        "residual_risk": "Extremely low — three independent integrity checks.",
    },
    {
        "id": "T3",
        "name": "Identity Spoofing / Impersonation",
        "category": "Authentication",
        "description": (
            "Malicious party Mallory pretends to be Alice and sends "
            "fabricated requests to the server."
        ),
        "mitigation": (
            "Every request requires a valid JWT signed with the server's "
            "HMAC secret.  JWTs are issued only after successful PBKDF2 "
            "password verification.  Each envelope carries an RSA-PSS "
            "signature using the client's private key; the server verifies "
            "against the registered public key."
        ),
        "residual_risk": "Low — requires compromise of both JWT secret AND client private key.",
    },
    {
        "id": "T4",
        "name": "Replay Attack",
        "category": "Authentication / Integrity",
        "description": (
            "Mallory records a valid request from Alice and re-sends it "
            "later to trigger duplicate inferences or manipulate logs."
        ),
        "mitigation": (
            "Envelope timestamp is checked against a ±30-second window.  "
            "A 256-bit random nonce embedded in the envelope ensures that "
            "even two requests within the window are distinct.  JWT 'jti' "
            "field uniquely identifies each token; revoked JTIs are tracked."
        ),
        "residual_risk": "Low — replays are rejected after 30 seconds.",
    },
    {
        "id": "T5",
        "name": "Denial of Service (DoS)",
        "category": "Availability",
        "description": (
            "Attacker floods the server with invalid requests to exhaust "
            "CPU (RSA decryption is expensive)."
        ),
        "mitigation": (
            "JWT authentication check occurs BEFORE expensive RSA "
            "decryption.  Invalid or missing tokens are rejected instantly "
            "with a 401/403 response — no cryptographic work performed.  "
            "Rate limiting can be added at the reverse-proxy layer."
        ),
        "residual_risk": "Medium — network-layer DoS requires additional infrastructure controls.",
    },
    {
        "id": "T6",
        "name": "Private Key Compromise",
        "category": "Confidentiality / Integrity",
        "description": (
            "Attacker gains access to the server or client private key file."
        ),
        "mitigation": (
            "Private keys can be stored password-encrypted (PEM with "
            "BestAvailableEncryption).  Per-message ephemeral AES keys "
            "limit the impact — past sessions remain confidential "
            "(forward secrecy property).  Key revocation is supported "
            "by replacing the key pair and invalidating all JWTs."
        ),
        "residual_risk": "Medium — physical / OS security of key storage is critical.",
    },
    {
        "id": "T7",
        "name": "SQL / Injection Attacks",
        "category": "Integrity",
        "description": (
            "Attacker injects malicious data into username/password fields "
            "to bypass authentication."
        ),
        "mitigation": (
            "The demo uses a simple in-memory dict, not SQL.  Credentials "
            "are validated via constant-time PBKDF2 comparison — no query "
            "construction involved.  Input length is not constrained in "
            "the stub but should be in production."
        ),
        "residual_risk": "Low for current design; standard for production DB integration.",
    },
    {
        "id": "T8",
        "name": "Non-Repudiation Failure",
        "category": "Non-repudiation",
        "description": (
            "Alice denies having sent a particular image or the server "
            "denies having generated a particular report."
        ),
        "mitigation": (
            "Every client request envelope is signed with Alice's RSA "
            "private key (PSS scheme).  The signature can be verified "
            "by any party holding Alice's public key.  Similarly, every "
            "server response is signed with the server's private key."
        ),
        "residual_risk": "Low — non-repudiation holds as long as private keys are uncompromised.",
    },
]


def main():
    print("\n" + "=" * 70)
    print("  MedVLM-IS — Threat Model Analysis")
    print("  Secure Medical Image Report Generation System")
    print("=" * 70)

    for t in THREATS:
        print(f"\n{'─'*70}")
        print(f"  {t['id']}: {t['name']}  [{t['category']}]")
        print(f"{'─'*70}")
        print(f"  Threat     : {t['description']}")
        print(f"  Mitigation : {t['mitigation']}")
        print(f"  Residual   : {t['residual_risk']}")

    print(f"\n{'═'*70}")
    print("  Security Property Coverage Summary")
    print(f"{'─'*70}")
    coverage = {
        "Confidentiality": "AES-256-GCM + RSA-OAEP key wrap + TLS",
        "Integrity":       "GCM auth tag + HMAC-SHA256 + RSA-PSS",
        "Authentication":  "JWT (HS256) + PBKDF2 passwords",
        "Non-repudiation": "RSA-PSS signatures (client & server)",
        "Availability":    "JWT auth gate before expensive ops; rate-limit ready",
        "Forward secrecy": "Ephemeral per-message AES/HMAC keys",
        "Replay defence":  "Timestamp window + nonce + JWT jti revocation list",
    }
    for prop, mechanism in coverage.items():
        print(f"  {prop:<22} {mechanism}")
    print(f"{'═'*70}\n")


if __name__ == "__main__":
    main()
