GameVault Scout v2.0.0 - Local Code-Signing Trust Guide
========================================================

Why this exists
---------------
All GameVault Scout Windows binaries (GameVaultScout.exe, Uninstall.exe, and
GameVaultScout-2.0.0-Setup.exe) are Authenticode-signed using SHA-256 with a
dedicated local code-signing certificate:

  Subject : CN=GameVault Scout (Local Code Signing), O=GameVault Scout
  Scope   : Basic Constraints CA:FALSE (cannot act as a CA or sign websites)
  Usage   : Digital Signature + Code Signing EKU only

Because this is a self-signed certificate (not issued by a paid public CA),
Windows only treats it as trusted on PCs where you explicitly install the
public certificate (GameVaultScout-CodeSign.cer).

Note: Never install an untrusted third-party root certificate. Only use this
on your own PC where you want Windows to recognize your local GameVault Scout
binaries as signed and verified.

How to trust on your PC (2 steps)
---------------------------------
1. Double-click:  Trust-GameVaultScout-Cert.bat
   (Approve the UAC prompt to import GameVaultScout-CodeSign.cer into
    LocalMachine\Root and LocalMachine\TrustedPublisher, unblock adjacent
    GameVault Scout files, and verify their Authenticode signatures.)

   Tip: If you keep GameVaultScout-2.0.0-Setup.exe or GameVaultScout.exe in
   the same folder (or parent folder), the script automatically clears Windows
   Mark-of-the-Web and verifies Get-AuthenticodeSignature Status = Valid.

2. Run GameVaultScout-2.0.0-Setup.exe (or GameVaultScout.exe).

How to remove trust at any time
-------------------------------
Double-click:  Remove-GameVaultScout-Cert.bat
This removes the certificate from both LocalMachine and CurrentUser Root and
TrustedPublisher stores.
