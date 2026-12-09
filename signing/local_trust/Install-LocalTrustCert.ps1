param(
    [switch]$CurrentUser,
    [switch]$PauseOnExit
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CertPath = Join-Path $ScriptDir "GameVaultScout-CodeSign.cer"

if (-not (Test-Path -LiteralPath $CertPath)) {
    Write-Error "Certificate file not found: $CertPath"
    if ($PauseOnExit) { Read-Host "Press Enter to close" | Out-Null }
    exit 1
}

$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath)
$sha256 = [System.BitConverter]::ToString(
    [System.Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)
).Replace("-", "")

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " GameVault Scout - Local Code-Signing Certificate Trust" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Subject     : $($cert.Subject)"
Write-Host "Issuer      : $($cert.Issuer)"
Write-Host "Valid Until : $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host "SHA-1       : $($cert.Thumbprint)"
Write-Host "SHA-256     : $sha256"
Write-Host ""

$StoreScope = if ($CurrentUser) { "CurrentUser" } else { "LocalMachine" }

if (-not $CurrentUser) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $isAdmin) {
        Write-Host "Requesting Administrator privileges to install into LocalMachine certificate stores..." -ForegroundColor Yellow
        $argList = @(
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", "`"$PSCommandPath`"",
            "-PauseOnExit"
        )
        $proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru
        exit $proc.ExitCode
    }
}

foreach ($storeName in @("Root", "TrustedPublisher")) {
    $storeLocation = "Cert:\$StoreScope\$storeName"
    $existingPath = Join-Path $storeLocation $cert.Thumbprint
    if (Test-Path -LiteralPath $existingPath) {
        Write-Host "[OK] Already trusted in $storeLocation" -ForegroundColor Green
    } else {
        Import-Certificate -FilePath $CertPath -CertStoreLocation $storeLocation | Out-Null
        Write-Host "[OK] Imported into $storeLocation" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Checking nearby GameVault Scout files (Unblock + Signature check)..." -ForegroundColor Cyan

$searchDirs = @(
    $ScriptDir,
    (Split-Path -Parent $ScriptDir),
    (Join-Path $env:LOCALAPPDATA "Programs\GameVault Scout")
) | Select-Object -Unique

$candidateFiles = @(
    "GameVaultScout-2.0.0-Setup.exe",
    "GameVaultScout.exe",
    "Uninstall.exe",
    "GameVaultScout-2.0.0-Portable-win64.zip"
)

$foundAny = $false
foreach ($dir in $searchDirs) {
    if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
    foreach ($name in $candidateFiles) {
        $full = Join-Path $dir $name
        if (Test-Path -LiteralPath $full) {
            $foundAny = $true
            try {
                Unblock-File -LiteralPath $full -ErrorAction SilentlyContinue
            } catch {}

            if ($name.EndsWith(".exe")) {
                $sig = Get-AuthenticodeSignature -FilePath $full
                $color = if ($sig.Status -eq "Valid") { "Green" } else { "Yellow" }
                Write-Host ("  {0} -> Status: {1} | Signer: {2}" -f $full, $sig.Status, $sig.SignerCertificate.Subject) -ForegroundColor $color
            } else {
                Write-Host ("  {0} -> Unblocked (Mark-of-the-Web cleared)" -f $full) -ForegroundColor Green
            }
        }
    }
}

if (-not $foundAny) {
    Write-Host "  (No binaries found adjacent to script; certificate trust is active for all signed GameVault Scout binaries.)"
}

Write-Host ""
Write-Host "Done! To undo this later, run Remove-GameVaultScout-Cert.bat." -ForegroundColor Cyan

if ($PauseOnExit) {
    Write-Host ""
    Read-Host "Press Enter to close" | Out-Null
}
