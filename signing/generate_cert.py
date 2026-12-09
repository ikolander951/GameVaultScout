from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

SIGNING_DIR = Path(__file__).resolve().parent
KEY_PATH = SIGNING_DIR / "GameVaultScout-CodeSign.key"
PEM_PATH = SIGNING_DIR / "GameVaultScout-CodeSign.pem"
CER_PATH = SIGNING_DIR / "GameVaultScout-CodeSign.cer"

OPENSSL_CONFIG = """[req]
distinguished_name = dn
x509_extensions = v3_codesign
prompt = no

[dn]
CN = GameVault Scout (Local Code Signing)
O = GameVault Scout

[v3_codesign]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
"""


def ensure_local_cert(force: bool = False) -> tuple[Path, Path, Path]:
    SIGNING_DIR.mkdir(parents=True, exist_ok=True)

    if force or not (KEY_PATH.exists() and PEM_PATH.exists() and CER_PATH.exists()):
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False, encoding="utf-8") as cfg:
            cfg.write(OPENSSL_CONFIG)
            cfg_path = Path(cfg.name)

        try:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:4096",
                    "-nodes",
                    "-sha256",
                    "-days",
                    "3650",
                    "-config",
                    str(cfg_path),
                    "-keyout",
                    str(KEY_PATH),
                    "-out",
                    str(PEM_PATH),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            os.chmod(KEY_PATH, 0o600)

            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(PEM_PATH),
                    "-outform",
                    "DER",
                    "-out",
                    str(CER_PATH),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
        finally:
            cfg_path.unlink(missing_ok=True)

    return KEY_PATH, PEM_PATH, CER_PATH


def print_cert_info() -> None:
    for algo in ("-sha1", "-sha256"):
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(PEM_PATH), "-noout", "-fingerprint", algo],
            text=True,
        ).strip()
        print(out)


def main() -> None:
    ensure_local_cert()
    print(f"Certificate ready: {PEM_PATH}")
    print(f"DER public cert:   {CER_PATH}")
    print_cert_info()


if __name__ == "__main__":
    main()
