# GameVault Scout v2.3.0 (Windows x64)

Universal Game Scraper, Allowlisted Legal-Source Downloader, Quarantine Auditor, ES-DE Library Sorter & BIOS Checker.

## Windows Releases

Each release build from `build_windows.py` produces two Windows x64 deliverables in `dist/`:

1. **Windows Installer (`GameVaultScout-2.3.0-Setup.exe`)**
   - Single-file 64-bit Windows Setup wizard (`< 19.5 MB`) installing to `C:\Program Files\GameVault Scout`.
   - Automatically registers the local code-signing certificate (`GameVaultScout-CodeSign.cer`) in Windows `Root` and `TrustedPublisher` stores during installation, and removes it automatically on uninstall.
   - Includes Start Menu shortcuts, optional Desktop shortcut, optional Explorer folder right-click context menu (`Audit with GameVault Scout`), and Windows Add/Remove Programs uninstaller.
   - Stores per-user settings in `%APPDATA%\GameVaultScout\config.json` and logs in `%LOCALAPPDATA%\GameVaultScout\logs\`.

2. **Portable Edition (`GameVaultScout-2.3.0-Portable-win64.zip`)**
   - Extract anywhere and double-click `GameVaultScout.exe`.
   - Includes `portable.flag` (storing settings and logs inside `data\`) and a `local-trust\` folder with the public code-signing certificate and optional trust scripts.

## Features
- Self-contained native 64-bit `GameVaultScout.exe` (no Python installation required).
- Windows 11-inspired desktop UI with left navigation rail (`Scout & Download`, `Legal Sources`, `Security Auditor`, `Vault & Quarantine`, `BIOS Checker`, `Settings`), System Auto / Obsidian Dark / Daylight Light themes (`darkdetect` + DWM chrome), custom vector icons, toast notifications, and keyboard shortcuts.
- **Allowlisted Legal-Source Downloader** (`app/data/sources.yaml`, SHA-256 locked at build time): strict `AllowlistGate` + fail-closed `robots.txt` + honest `GameVaultScout/<version>` User-Agent supporting Internet Archive (license-checked), PDRoms (homebrew), and itch.io (discovery-only with verified local import).
- **Per-Site Crawl Settings & Adaptive Backoff**: hostname/subdomain profiles (`Settings -> Sites`), honest `GameVaultScout/<version>` User-Agent (zero UA spoofing), DPAPI-encrypted cookies, `Retry-After` handling, automatic backoff on HTTP 429/503/timeouts, `robots.txt` toggle, and fast-fail for restricted Internet Archive items.
- **Multi-Layer Security & Structure Auditor**: Windows Defender CLI (`MpCmdRun.exe`), heuristic & double-extension checks, PE magic-byte spoofing detection, 13 console/PC structure profiles, optional VirusTotal SHA-256 hash checks, and HTML/JSON audit report export.
- **Verified ROM Library Sorter**: sorts audit-verified (`PASS`) downloads into `<ROM root>\<system>` (default `C:\Emulation\roms`) with dry-run preview, No-Intro/Redump subfolder rules, ES-DE `<Title>.m3u\` directory-as-file multi-disc playlists (one launch file per disc; never for `3do`), editable "Better on PC" skip list, non-game flagging, `media` junction protection, Recycle Bin-only deletions (`SHFileOperationW` + `FOF_ALLOWUNDO`), SHA-256 conflict safety, manifest CSV logging, and SHA-256-verified Undo.
- **BIOS Checker**: verifies local BIOS files (`C:\Emulation\bios`) by MD5 against bundled EmuDeck & Libretro tables (`app/data/bios_requirements.json`), installs from local files/ZIPs with pre-copy MD5 verification and automatic `.bak-YYYYMMDD-HHMMSS` backups, exports missing lists (text/CSV), and never downloads BIOS files.
- **Built-in GitHub Releases Auto-Updater**: startup & manual checks (`Help -> Check for Updates`), mandatory SHA-256 verification before launching the Setup installer or revealing the Portable ZIP.

## Building from Source (Linux Cross-Build)
```bash
python3 build_windows.py
```

`build_windows.py` reads `APP_VERSION` from `app/app_paths.py`, regenerates `app/_sources_digest.py`, and writes both release deliverables to `dist/`:
- `dist/GameVaultScout-2.3.0-Setup.exe`
- `dist/GameVaultScout-2.3.0-Portable-win64.zip`

Local code-signing keys (`signing/*.key`, `*.pfx`, `*.p12`) are generated on demand at build time, ignored by Git, and never packaged into release artifacts.
