# GameVault Scout v2.2.0 (Windows x64)

Universal Game Scraper, Quarantine Downloader & Multi-Layer Security Auditor.

## Windows Releases

Each release build from `build_windows.py` produces two Windows x64 deliverables in `dist/`:

1. **Windows Installer (`GameVaultScout-2.2.0-Setup.exe`)**
   - Single-file 64-bit Windows Setup wizard (`< 19.5 MB`) installing to `C:\Program Files\GameVault Scout`.
   - Automatically registers the local code-signing certificate (`GameVaultScout-CodeSign.cer`) in Windows `Root` and `TrustedPublisher` stores during installation, and removes it automatically on uninstall.
   - Includes Start Menu shortcuts, optional Desktop shortcut, optional Explorer folder right-click context menu (`Audit with GameVault Scout`), and Windows Add/Remove Programs uninstaller.
   - Stores per-user settings in `%APPDATA%\GameVaultScout\config.json` and logs in `%LOCALAPPDATA%\GameVaultScout\logs\`.

2. **Portable Edition (`GameVaultScout-2.2.0-Portable-win64.zip`)**
   - Extract anywhere and double-click `GameVaultScout.exe`.
   - Includes `portable.flag` (storing settings and logs inside `data\`) and a `local-trust\` folder with the public code-signing certificate and optional trust scripts.

## Features
- Self-contained native 64-bit `GameVaultScout.exe` (no Python installation required).
- Windows 11-inspired desktop UI with left navigation rail (`Scout & Download`, `Security Auditor`, `Vault & Quarantine`, `Settings`), System Auto / Obsidian Dark / Daylight Light themes (`darkdetect` + DWM chrome), custom vector icons, toast notifications, and keyboard shortcuts (`Ctrl+1..4`, `Ctrl+L`, `Ctrl+F`, `Ctrl+E`, `F5`).
- Universal site-agnostic scraper with `curl_cffi` TLS impersonation, clipboard paste, recent URL history, filter chips, and resumable quarantine downloader with live speed & ETA telemetry.
- Multi-layer security & structure auditor: Windows Defender CLI (`MpCmdRun.exe`), heuristic & double-extension checks, PE magic-byte spoofing detection, 13 console/PC structure profiles, optional VirusTotal SHA-256 hash checks, and HTML/JSON audit report export.
- Dedicated Vault & Quarantine browser to inspect staged downloads and organized library titles.
- Drag & drop files or folders anywhere onto the window (or pass `--audit <path>`) to audit immediately.
- Built-in GitHub Releases auto-updater (`Help -> Check for Updates`, optional startup check, and SHA-256 integrity verification before launching the installer or revealing the portable ZIP).

## Building from Source (Linux Cross-Build)
```bash
python3 build_windows.py
```

`build_windows.py` reads `APP_VERSION` from `app/app_paths.py` and writes both release deliverables to `dist/`:
- `dist/GameVaultScout-2.2.0-Setup.exe`
- `dist/GameVaultScout-2.2.0-Portable-win64.zip`

Local code-signing keys (`signing/*.key`, `*.pfx`, `*.p12`) are generated on demand at build time, ignored by Git, and never packaged into release artifacts.
