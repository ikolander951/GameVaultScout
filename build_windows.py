from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent
APP_SRC_DIR = ROOT / "app"
ASSETS_DIR = ROOT / "assets"
LAUNCHER_DIR = ROOT / "launcher"
INSTALLER_DIR = ROOT / "installer"
SIGNING_DIR = ROOT / "signing"
LOCAL_TRUST_SRC = SIGNING_DIR / "local_trust"
BUILD_DIR = ROOT / "build"
CACHE_DIR = BUILD_DIR / "cache"
WHEELS_DIR = CACHE_DIR / "wheels"
DIST_DIR = ROOT / "dist"
STAGE_DIR = DIST_DIR / "GameVaultScout-win64"

def _load_app_version() -> str:
    app_paths_file = APP_SRC_DIR / "app_paths.py"
    text = app_paths_file.read_text(encoding="utf-8")
    match = re.search(r'^APP_VERSION\s*=\s*["\']([^"\']+)["\']', text, flags=re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not find APP_VERSION in {app_paths_file}")
    return match.group(1).strip()


def _version_to_quad(version: str) -> str:
    parts = [int(p) for p in re.findall(r"\d+", version)]
    while len(parts) < 4:
        parts.append(0)
    return ".".join(str(p) for p in parts[:4])


APP_VERSION = _load_app_version()
APP_VERSION_QUAD = _version_to_quad(APP_VERSION)
PYTHON_EMBED_VERSION = "3.12.10"
PYTHON_EMBED_URL = f"https://www.python.org/ftp/python/{PYTHON_EMBED_VERSION}/python-{PYTHON_EMBED_VERSION}-embed-amd64.zip"
PYTHON_EMBED_ZIP = CACHE_DIR / f"python-{PYTHON_EMBED_VERSION}-embed-amd64.zip"

SETUP_EXE_NAME = f"GameVaultScout-{APP_VERSION}-Setup.exe"
PORTABLE_ZIP_NAME = f"GameVaultScout-{APP_VERSION}-Portable-win64.zip"


def get_release_artifact_names() -> tuple[str, str]:
    return (SETUP_EXE_NAME, PORTABLE_ZIP_NAME)


def get_release_artifact_paths() -> tuple[Path, Path]:
    return (DIST_DIR / SETUP_EXE_NAME, DIST_DIR / PORTABLE_ZIP_NAME)

# Windows OS system DLLs that are guaranteed to exist on Windows 10/11 (not bundled)
OS_DLL_ALLOWLIST = {
    "advapi32.dll",
    "authz.dll",
    "avrt.dll",
    "bcrypt.dll",
    "cabinet.dll",
    "cfgmgr32.dll",
    "clbcatq.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "credui.dll",
    "crypt32.dll",
    "cryptui.dll",
    "d2d1.dll",
    "dbghelp.dll",
    "dhcpcsvc.dll",
    "dnsapi.dll",
    "dwmapi.dll",
    "dwrite.dll",
    "dxgi.dll",
    "dxva2.dll",
    "evr.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "glu32.dll",
    "hid.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "ksuser.dll",
    "mf.dll",
    "mfplat.dll",
    "mfreadwrite.dll",
    "mpr.dll",
    "mscms.dll",
    "msi.dll",
    "msimg32.dll",
    "msvcrt.dll",
    "mswsock.dll",
    "ncrypt.dll",
    "netapi32.dll",
    "netutils.dll",
    "normaliz.dll",
    "ntdll.dll",
    "ntdsapi.dll",
    "ole32.dll",
    "oleacc.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "pdh.dll",
    "powrprof.dll",
    "propsys.dll",
    "psapi.dll",
    "rasapi32.dll",
    "rpcrt4.dll",
    "rtworkq.dll",
    "samcli.dll",
    "sechost.dll",
    "secur32.dll",
    "sensapi.dll",
    "setupapi.dll",
    "shcore.dll",
    "shell32.dll",
    "shlwapi.dll",
    "srvcli.dll",
    "taskschd.dll",
    "ucrtbase.dll",
    "uiautomationcore.dll",
    "urlmon.dll",
    "user32.dll",
    "userenv.dll",
    "usp10.dll",
    "uxtheme.dll",
    "version.dll",
    "vssapi.dll",
    "wevtapi.dll",
    "winhttp.dll",
    "wininet.dll",
    "winmm.dll",
    "winspool.drv",
    "wintrust.dll",
    "wkscli.dll",
    "wlanapi.dll",
    "wldap32.dll",
    "ws2_32.dll",
    "wtsapi32.dll",
}

OS_DLL_PREFIXES = (
    "api-ms-win-",
    "ext-ms-win-",
    "d3d",
)


def is_os_dll(dll_name: str) -> bool:
    low = dll_name.lower()
    if low in OS_DLL_ALLOWLIST:
        return True
    return any(low.startswith(pref) for pref in OS_DLL_PREFIXES)


def run_step(cmd: list[str], cwd: Path | None = None) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd or ROOT, check=True)


def get_pe_imports(binary_path: Path) -> list[str]:
    proc = subprocess.run(
        ["x86_64-w64-mingw32-objdump", "-p", str(binary_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    imports: list[str] = []
    for line in proc.stdout.splitlines():
        m = re.search(r"DLL Name:\s+(\S+)", line)
        if m:
            imports.append(m.group(1).strip())
    return imports


def step_generate_assets() -> None:
    print("\n=== [1/7] Generating icons and NSIS graphics ===")
    run_step([sys.executable, str(ASSETS_DIR / "generate_assets.py")])


def step_compile_launcher() -> Path:
    print("\n=== [2/7] Compiling native Windows launcher (GameVaultScout.exe) ===")
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    res_obj = BUILD_DIR / "resource.o"
    exe_out = BUILD_DIR / "GameVaultScout.exe"

    run_step(
        ["x86_64-w64-mingw32-windres", "resource.rc", "-O", "coff", "-o", str(res_obj)],
        cwd=LAUNCHER_DIR,
    )
    run_step(
        [
            "x86_64-w64-mingw32-gcc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-mwindows",
            "-municode",
            "-static-libgcc",
            "main.c",
            str(res_obj),
            "-o",
            str(exe_out),
            "-lshell32",
            "-luser32",
            "-lole32",
        ],
        cwd=LAUNCHER_DIR,
    )

    imports = get_pe_imports(exe_out)
    print("GameVaultScout.exe DLL imports:", imports)
    non_os = [d for d in imports if not is_os_dll(d)]
    if non_os:
        raise RuntimeError(f"Launcher has unexpected non-OS DLL dependencies: {non_os}")
    return exe_out


def step_fetch_runtime() -> None:
    print("\n=== [3/7] Downloading embedded Python 3.12 & win_amd64 wheels ===")
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    WHEELS_DIR.mkdir(parents=True, exist_ok=True)

    if not PYTHON_EMBED_ZIP.exists():
        print(f"Downloading {PYTHON_EMBED_URL} ...")
        with urllib.request.urlopen(PYTHON_EMBED_URL, timeout=60) as resp:
            PYTHON_EMBED_ZIP.write_bytes(resp.read())
    else:
        print(f"Using cached {PYTHON_EMBED_ZIP.name}")

    for old_whl in WHEELS_DIR.glob("*.whl"):
        if old_whl.name.startswith(("pyside6_essentials-", "shiboken6-")) and "6.8.3" not in old_whl.name:
            old_whl.unlink()
        if old_whl.name.startswith(("requests-", "urllib3-", "charset_normalizer-", "idna-")):
            old_whl.unlink()

    run_step(
        [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--dest",
            str(WHEELS_DIR),
            "--platform",
            "win_amd64",
            "--python-version",
            "312",
            "--implementation",
            "cp",
            "--only-binary=:all:",
            "PySide6-Essentials==6.8.3",
            "curl_cffi>=0.13.0",
            "beautifulsoup4>=4.12.0",
            "darkdetect>=0.8.0",
            "PyYAML>=6.0",
        ]
    )


def _unpack_wheel(whl_path: Path, site_packages: Path) -> None:
    with zipfile.ZipFile(whl_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            rel = member.filename
            parts = rel.split("/")
            if len(parts) >= 3 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib"):
                rel = "/".join(parts[2:])
                if not rel:
                    continue
            dest = (site_packages / rel).resolve()
            if not dest.is_relative_to(site_packages.resolve()):
                raise RuntimeError(f"Unsafe path in wheel {whl_path.name}: {member.filename}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)


def generate_sources_digest(
    sources_yaml: Path | None = None,
    digest_module: Path | None = None,
) -> str:
    """Compute SHA-256 of bundled app/data/sources.yaml and write app/_sources_digest.py."""
    src_path = sources_yaml or (APP_SRC_DIR / "data" / "sources.yaml")
    out_path = digest_module or (APP_SRC_DIR / "_sources_digest.py")
    if not src_path.is_file():
        raise FileNotFoundError(f"Bundled sources.yaml not found: {src_path}")
    digest = _sha256_file(src_path)
    content = (
        "# Auto-generated by build_windows.py — DO NOT HAND-EDIT.\n"
        "from __future__ import annotations\n\n"
        f'SOURCES_YAML_SHA256 = "{digest}"\n'
    )
    out_path.write_text(content, encoding="utf-8")
    return digest


def step_stage_bundle(exe_path: Path) -> None:
    print("\n=== [4/7] Staging GameVaultScout-win64 bundle ===")
    digest = generate_sources_digest()
    print(f"Generated app/_sources_digest.py (sha256:{digest[:16]}...)")
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    # Top-level executable, qt.conf, and docs
    shutil.copy2(exe_path, STAGE_DIR / "GameVaultScout.exe")
    (STAGE_DIR / "qt.conf").write_text(
        "[Paths]\nPrefix = runtime/Lib/site-packages/PySide6\nPlugins = plugins\n",
        encoding="utf-8",
    )
    shutil.copy2(ROOT / "changelog.html", STAGE_DIR / "changelog.html")
    shutil.copy2(ROOT / "LICENSE.txt", STAGE_DIR / "LICENSE.txt")

    # Python app sources (.py, including subpackages like app/sources/) and bundled data files (app/data/*)
    app_dest = STAGE_DIR / "app"
    app_dest.mkdir(parents=True, exist_ok=True)
    for py_file in sorted(APP_SRC_DIR.rglob("*.py")):
        if "__pycache__" in py_file.parts:
            continue
        rel = py_file.relative_to(APP_SRC_DIR)
        target = app_dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(py_file, target)
    app_data_src = APP_SRC_DIR / "data"
    if app_data_src.is_dir():
        app_data_dest = app_dest / "data"
        app_data_dest.mkdir(parents=True, exist_ok=True)
        for data_file in sorted(app_data_src.rglob("*")):
            if data_file.is_file():
                rel = data_file.relative_to(app_data_src)
                target = app_data_dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(data_file, target)

    # Runtime visual assets
    assets_dest = STAGE_DIR / "assets"
    assets_dest.mkdir(parents=True, exist_ok=True)
    for asset_name in (
        "GameVaultScout.ico",
        "icon_256.png",
        "icon_64.png",
        "chevron_down_dark.png",
        "chevron_down_light.png",
        "chevron_up_dark.png",
        "chevron_up_light.png",
    ):
        shutil.copy2(ASSETS_DIR / asset_name, assets_dest / asset_name)

    # Embedded Python 3.12 runtime
    runtime_dir = STAGE_DIR / "runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(PYTHON_EMBED_ZIP, "r") as zf:
        zf.extractall(runtime_dir)

    site_packages = runtime_dir / "Lib" / "site-packages"
    site_packages.mkdir(parents=True, exist_ok=True)

    wheels = sorted(WHEELS_DIR.glob("*.whl"))
    if not wheels:
        raise RuntimeError(f"No wheel files found in {WHEELS_DIR}")
    for whl in wheels:
        print(f"Unpacking {whl.name} ...")
        _unpack_wheel(whl, site_packages)

    # Configure python312._pth for isolated embedded execution
    (runtime_dir / "python312._pth").write_text(
        "python312.zip\n.\nLib\\site-packages\n..\\app\nimport site\n",
        encoding="utf-8",
    )


def _repack_python_stdlib_zip(runtime_dir: Path) -> None:
    stdlib_zip = runtime_dir / f"python{PYTHON_EMBED_VERSION.split('.')[0]}{PYTHON_EMBED_VERSION.split('.')[1]}.zip"
    if not stdlib_zip.exists():
        return
    skip_prefixes = (
        "pydoc_data/",
        "lib2to3/",
        "unittest/",
        "sqlite3/",
        "turtledemo/",
        "tkinter/",
        "idlelib/",
        "test/",
        "multiprocessing/",
        "msilib/",
        "xml/dom/",
        "xml/sax/",
        "xmlrpc/",
        "venv/",
        "ensurepip/",
        "curses/",
        "dbm/",
        "wsgiref/",
    )
    skip_exact = {
        "pydoc.pyc",
        "doctest.pyc",
        "pdb.pyc",
        "turtle.pyc",
        "mailbox.pyc",
        "tarfile.pyc",
        "imaplib.pyc",
        "poplib.pyc",
        "smtplib.pyc",
        "ftplib.pyc",
        "nntplib.pyc",
        "telnetlib.pyc",
    }
    tmp_zip = stdlib_zip.with_suffix(".zip.tmp")
    before_bytes = stdlib_zip.stat().st_size
    kept = 0
    skipped = 0
    with zipfile.ZipFile(stdlib_zip, "r") as zin, zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_STORED) as zout:
        for info in zin.infolist():
            name_norm = info.filename.replace("\\", "/")
            if name_norm.startswith(skip_prefixes) or name_norm in skip_exact:
                skipped += 1
                continue
            zout.writestr(info.filename, zin.read(info.filename), compress_type=zipfile.ZIP_STORED)
            kept += 1
    os.replace(tmp_zip, stdlib_zip)
    after_bytes = stdlib_zip.stat().st_size
    print(f"Repacked {stdlib_zip.name} (ZIP_STORED): kept {kept}, skipped {skipped} ({before_bytes/1024:.0f} KB -> {after_bytes/1024:.0f} KB)")


def step_prune_and_audit() -> None:
    print("\n=== [5/7] Pruning unused PySide6/Python artifacts & auditing PE DLL closure ===")
    runtime_dir = STAGE_DIR / "runtime"
    site_packages = runtime_dir / "Lib" / "site-packages"
    pyside_dir = site_packages / "PySide6"
    shiboken_dir = site_packages / "shiboken6"

    # 1. Remove dev-only and WebEngine-only directories and files
    dev_dirs = [
        pyside_dir / "include",
        pyside_dir / "typesystems",
        pyside_dir / "glue",
        pyside_dir / "qml",
        pyside_dir / "translations",
        pyside_dir / "scripts",
        pyside_dir / "resources",
        pyside_dir / "metatypes",
        pyside_dir / "doc",
        shiboken_dir / "include",
        shiboken_dir / "lib",
    ]
    for d in dev_dirs:
        if d.exists():
            shutil.rmtree(d)

    for dist_info in site_packages.glob("*.dist-info"):
        rec = dist_info / "RECORD"
        if rec.exists() and dist_info.name.startswith("PySide6_Essentials-"):
            rec.unlink()
        for sub_name in ("licenses", "sboms"):
            sub_dir = dist_info / sub_name
            if sub_dir.exists():
                shutil.rmtree(sub_dir)

    for base in (pyside_dir, shiboken_dir):
        for pat in ("*.pyi", "*.lib", "*.pdb"):
            for p in base.rglob(pat):
                p.unlink()

    for exe in pyside_dir.glob("*.exe"):
        exe.unlink()

    # 2. Remove unused embedded-Python binaries/extensions and repack stdlib zip
    # (_lzma.pyd stays: xdelta patches can be packed with it)
    for unused_rt in (
        "sqlite3.dll",
        "_sqlite3.pyd",
        "python.cat",
        "_msi.pyd",
        "_wmi.pyd",
        "winsound.pyd",
        "python.exe",
        "pythonw.exe",
        "_bz2.pyd",
        "_multiprocessing.pyd",
        "_zoneinfo.pyd",
    ):
        rt_file = runtime_dir / unused_rt
        if rt_file.exists():
            rt_file.unlink()
    _repack_python_stdlib_zip(runtime_dir)

    # PyYAML's C reader is optional and the app never asks for it: PyYAML uses its Python one
    for yaml_c_reader in (site_packages / "yaml").glob("_yaml*.pyd"):
        yaml_c_reader.unlink()

    # 3. Keep only required PySide6 .pyd modules
    keep_pyside_pyds = {"QtCore.pyd", "QtGui.pyd", "QtWidgets.pyd"}
    for pyd in pyside_dir.glob("*.pyd"):
        if pyd.name not in keep_pyside_pyds:
            pyd.unlink()

    # 4. Filter Qt plugins to only what Qt Widgets, icons and box art need
    plugins_dir = pyside_dir / "plugins"
    allowed_plugin_files = {
        "platforms": {"qwindows.dll", "qoffscreen.dll"},
        "styles": None,  # keep all style plugins
        "imageformats": {"qico.dll", "qjpeg.dll", "qwebp.dll"},  # box art is often JPEG or WebP
    }
    if plugins_dir.exists():
        for sub in list(plugins_dir.iterdir()):
            if not sub.is_dir():
                continue
            if sub.name not in allowed_plugin_files:
                shutil.rmtree(sub)
                continue
            allow_set = allowed_plugin_files[sub.name]
            if allow_set is not None:
                for dll in list(sub.glob("*.dll")):
                    if dll.name.lower() not in allow_set:
                        dll.unlink()

    # 5. Compute exact transitive PE DLL import closure for kept binaries
    all_dlls: dict[str, list[Path]] = {}
    for dll in STAGE_DIR.rglob("*.dll"):
        all_dlls.setdefault(dll.name.lower(), []).append(dll)

    seeds: list[Path] = [
        STAGE_DIR / "GameVaultScout.exe",
        runtime_dir / "python312.dll",
        runtime_dir / "python3.dll",
        shiboken_dir / "Shiboken.pyd",
        *(pyside_dir / name for name in sorted(keep_pyside_pyds)),
        *(plugins_dir.rglob("*.dll") if plugins_dir.exists() else []),
        *runtime_dir.glob("*.pyd"),
        *site_packages.rglob("*.pyd"),
    ]

    visited: set[Path] = set()
    required_dll_names: set[str] = set()
    queue: deque[Path] = deque(p for p in seeds if p.exists())

    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        for imp in get_pe_imports(cur):
            low = imp.lower()
            if low in all_dlls:
                required_dll_names.add(low)
                for match_path in all_dlls[low]:
                    if match_path not in visited:
                        queue.append(match_path)

    # Prune top-level PySide6/*.dll and shiboken6/*.dll not in transitive closure
    pruned_count = 0
    saved_bytes = 0
    for dll_dir in (pyside_dir, shiboken_dir):
        for dll in list(dll_dir.glob("*.dll")):
            if dll.name.lower() not in required_dll_names:
                saved_bytes += dll.stat().st_size
                dll.unlink()
                pruned_count += 1
    print(f"Pruned {pruned_count} unused PySide6/shiboken6 DLLs ({saved_bytes / (1024 * 1024):.1f} MB saved)")

    # 5. Final missing-DLL audit across every remaining .exe, .pyd, .dll in STAGE_DIR
    remaining_dll_names = {p.name.lower() for p in STAGE_DIR.rglob("*.dll")}
    missing_issues: list[tuple[str, str]] = []
    binaries = [
        *STAGE_DIR.rglob("*.exe"),
        *STAGE_DIR.rglob("*.pyd"),
        *STAGE_DIR.rglob("*.dll"),
    ]
    for bin_path in binaries:
        for imp in get_pe_imports(bin_path):
            low = imp.lower()
            if low not in remaining_dll_names and not is_os_dll(low):
                missing_issues.append((str(bin_path.relative_to(STAGE_DIR)), imp))

    if missing_issues:
        details = "\n".join(f"  {b} -> missing {d}" for b, d in missing_issues)
        raise RuntimeError(f"PE missing-DLL audit failed:\n{details}")
    print(f"PE missing-DLL audit PASSED across {len(binaries)} binaries.")


def _local_trust_payload() -> list[tuple[Path, str]]:
    cer_path = SIGNING_DIR / "GameVaultScout-CodeSign.cer"
    if not cer_path.is_file():
        raise FileNotFoundError(f"Missing public certificate: {cer_path}")
    items: list[tuple[Path, str]] = [(cer_path, cer_path.name)]
    for path in sorted(LOCAL_TRUST_SRC.iterdir()):
        if path.is_file() and path.suffix.lower() not in {".key", ".pfx", ".p12"}:
            items.append((path, path.name))
    return items


def step_ensure_signing_cert_and_sign_app() -> None:
    print("\n=== [5b/7] Generating local code-signing cert & signing GameVaultScout.exe ===")
    run_step([sys.executable, str(SIGNING_DIR / "generate_cert.py")])
    run_step([sys.executable, str(SIGNING_DIR / "sign_binary.py"), str(STAGE_DIR / "GameVaultScout.exe")])


def step_package_portable_zip() -> Path:
    print("\n=== [6/7] Building Portable Windows ZIP ===")
    zip_out = DIST_DIR / PORTABLE_ZIP_NAME
    if zip_out.exists():
        zip_out.unlink()

    with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for file_path in sorted(STAGE_DIR.rglob("*")):
            if file_path.is_dir():
                continue
            rel = file_path.relative_to(STAGE_DIR)
            zf.write(file_path, Path("GameVaultScout") / rel)
        for src_path, rel_name in _local_trust_payload():
            zf.write(src_path, Path("GameVaultScout") / "local-trust" / rel_name)
        zf.writestr("GameVaultScout/portable.flag", "Portable mode enabled: settings and logs are stored in ./data/\n")

    size_mb = zip_out.stat().st_size / (1024 * 1024)
    print(f"Created {zip_out} ({size_mb:.1f} MB)")
    return zip_out


def _get_cert_sha1_thumbprint() -> str:
    pem_path = SIGNING_DIR / "GameVaultScout-CodeSign.pem"
    out = subprocess.check_output(
        ["openssl", "x509", "-in", str(pem_path), "-noout", "-fingerprint", "-sha1"],
        text=True,
    ).strip()
    if "=" not in out:
        raise RuntimeError(f"Unexpected openssl fingerprint output: {out}")
    return out.split("=", 1)[1].replace(":", "").strip().upper()


def step_build_nsis_installer() -> Path:
    print("\n=== [7/7] Building & Signing NSIS 64-bit Windows Setup Installer ===")
    setup_out = DIST_DIR / SETUP_EXE_NAME
    if setup_out.exists():
        setup_out.unlink()

    portable_flag = STAGE_DIR / "portable.flag"
    if portable_flag.exists():
        portable_flag.unlink()

    cer_path = SIGNING_DIR / "GameVaultScout-CodeSign.cer"
    thumbprint = _get_cert_sha1_thumbprint()
    sign_cmd = f"{sys.executable} {SIGNING_DIR / 'sign_binary.py'}"
    run_step(
        [
            "makensis",
            f"-DAPP_VERSION={APP_VERSION}",
            f"-DAPP_VERSION_QUAD={APP_VERSION_QUAD}",
            f"-DSTAGE_DIR={STAGE_DIR}",
            f"-DASSETS_DIR={ASSETS_DIR}",
            f"-DCERT_CER={cer_path}",
            f"-DCERT_THUMBPRINT={thumbprint}",
            f"-DOUT_FILE={setup_out}",
            f"-DSIGN_CMD={sign_cmd}",
            str(INSTALLER_DIR / "GameVaultScout.nsi"),
        ]
    )

    run_step([sys.executable, str(SIGNING_DIR / "sign_binary.py"), str(setup_out)])

    size_bytes = setup_out.stat().st_size
    size_mb = size_bytes / (1024 * 1024)
    print(f"Created & signed {setup_out} ({size_bytes:,} bytes / {size_mb:.2f} MiB)")
    if size_bytes >= 19_500_000:
        raise RuntimeError(f"{setup_out.name} is too large ({size_bytes:,} bytes >= 19,500,000 byte limit)")
    return setup_out


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_no_private_keys_leaked(zips: list[Path]) -> None:
    forbidden = (".key", ".pfx", ".p12")
    for f in STAGE_DIR.rglob("*"):
        if f.is_file() and f.suffix.lower() in forbidden:
            raise RuntimeError(f"Private key leaked into stage dir: {f}")
    for zp in zips:
        with zipfile.ZipFile(zp, "r") as zf:
            for name in zf.namelist():
                if name.lower().endswith(forbidden):
                    raise RuntimeError(f"Private key leaked into zip {zp.name}: {name}")


def main() -> None:
    step_generate_assets()
    exe_path = step_compile_launcher()
    step_fetch_runtime()
    step_stage_bundle(exe_path)
    step_prune_and_audit()
    step_ensure_signing_cert_and_sign_app()
    zip_out = step_package_portable_zip()
    setup_out = step_build_nsis_installer()
    _assert_no_private_keys_leaked([zip_out])

    expected_setup, expected_portable = get_release_artifact_paths()
    if setup_out.resolve() != expected_setup.resolve() or not setup_out.is_file():
        raise RuntimeError(f"Expected installer artifact missing: {expected_setup}")
    if zip_out.resolve() != expected_portable.resolve() or not zip_out.is_file():
        raise RuntimeError(f"Expected portable artifact missing: {expected_portable}")

    stage_mb = sum(p.stat().st_size for p in STAGE_DIR.rglob("*") if p.is_file()) / (1024 * 1024)
    print(f"\nBuild complete for v{APP_VERSION}! Uncompressed app size: {stage_mb:.1f} MB")
    print("Release deliverables:")
    for artifact in (setup_out, zip_out):
        size_mb = artifact.stat().st_size / (1024 * 1024)
        digest = _sha256_file(artifact)
        print(f"  - {artifact} ({size_mb:.2f} MiB)  sha256:{digest}")


if __name__ == "__main__":
    main()
