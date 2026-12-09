from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SIGNING_DIR = Path(__file__).resolve().parent
DEFAULT_KEY = SIGNING_DIR / "GameVaultScout-CodeSign.key"
DEFAULT_PEM = SIGNING_DIR / "GameVaultScout-CodeSign.pem"


def sign_pe_file(target_path: Path) -> None:
    target = Path(target_path).resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Target PE file not found: {target}")

    tmp_out = target.with_name(target.name + ".signed.tmp")
    if tmp_out.exists():
        tmp_out.unlink()

    pfx_path = os.environ.get("SIGN_PFX", "").strip()
    pfx_pass = os.environ.get("SIGN_PFX_PASS", "").strip()
    tsa_url = os.environ.get("SIGN_TSA_URL", "").strip()

    try:
        if pfx_path:
            cmd = [
                "osslsigncode",
                "sign",
                "-pkcs12",
                pfx_path,
                "-h",
                "sha256",
                "-n",
                "GameVault Scout",
                "-in",
                str(target),
                "-out",
                str(tmp_out),
            ]
            if pfx_pass:
                cmd.extend(["-pass", pfx_pass])
            if tsa_url:
                cmd.extend(["-ts", tsa_url])
            subprocess.run(cmd, check=True)
            verify_cmd = ["osslsigncode", "verify", str(tmp_out)]
            if not pfx_pass:
                verify_cmd = ["osslsigncode", "verify", "-in", str(tmp_out)]
        else:
            if not DEFAULT_PEM.exists() or not DEFAULT_KEY.exists():
                raise FileNotFoundError(
                    f"Missing signing cert/key ({DEFAULT_PEM}, {DEFAULT_KEY}). Run signing/generate_cert.py first."
                )
            cmd = [
                "osslsigncode",
                "sign",
                "-certs",
                str(DEFAULT_PEM),
                "-key",
                str(DEFAULT_KEY),
                "-h",
                "sha256",
                "-n",
                "GameVault Scout",
                "-in",
                str(target),
                "-out",
                str(tmp_out),
            ]
            if tsa_url:
                cmd.extend(["-ts", tsa_url])
            subprocess.run(cmd, check=True)
            verify_cmd = [
                "osslsigncode",
                "verify",
                "-CAfile",
                str(DEFAULT_PEM),
                str(tmp_out),
            ]

        res = subprocess.run(verify_cmd, capture_output=True, text=True, check=True)
        combined = (res.stdout or "") + (res.stderr or "")
        if "Succeeded" not in combined and "Signature verification: ok" not in combined:
            raise RuntimeError(f"Unexpected osslsigncode verify output:\n{combined}")

        os.replace(tmp_out, target)
        print(f"Signed and verified: {target}")
    finally:
        if tmp_out.exists():
            tmp_out.unlink()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.stderr.write("Usage: python3 sign_binary.py <target_pe_file>\n")
        return 2
    sign_pe_file(Path(args[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
