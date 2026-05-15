"""
setup_tls.py
============
Generate a self-signed TLS certificate for the MedVLM-IS demo server.

Run once before starting the server with --tls:
    python setup_tls.py [--keys-dir keys] [--cn localhost]

Outputs
-------
  keys/server_cert.pem      — self-signed X.509 certificate
  keys/server_tls_key.pem   — RSA-2048 TLS private key (separate from signing key)

NOTE: Self-signed certs are for development/demo only.
      In production, obtain a cert from a trusted CA (Let's Encrypt, etc.).
"""

import argparse
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


def generate_self_signed_cert(cn: str = "localhost", keys_dir: str = "keys",
                               days: int = 365) -> None:
    Path(keys_dir).mkdir(parents=True, exist_ok=True)

    # Generate TLS key (separate from application signing key)
    tls_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MY"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MedVLM-IS Demo"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(tls_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn), x509.DNSName("127.0.0.1")]),
            critical=False,
        )
        .sign(tls_key, hashes.SHA256(), default_backend())
    )

    cert_path = Path(keys_dir) / "server_cert.pem"
    key_path  = Path(keys_dir) / "server_tls_key.pem"

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        tls_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    print(f"[TLS] Certificate  → {cert_path}")
    print(f"[TLS] Private key  → {key_path}")
    print(f"[TLS] Valid for {days} days, CN={cn}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--keys-dir", default="keys")
    p.add_argument("--cn",       default="localhost")
    p.add_argument("--days",     type=int, default=365)
    args = p.parse_args()
    generate_self_signed_cert(cn=args.cn, keys_dir=args.keys_dir, days=args.days)
