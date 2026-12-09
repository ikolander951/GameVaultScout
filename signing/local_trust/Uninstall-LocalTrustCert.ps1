param(
    [string]$Thumbprint = "",
    [switch]$PauseOnExit
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CertPath = Join-Path $ScriptDir "GameVaultScout-CodeSign.cer"

if (-not $Thumbprint) {
    if (-not (Test-Path -LiteralPath $CertPath)) {
        Write-Error "Certificate file not found and no -Thumbprint provided: $CertPath"
        if ($PauseOnExit) { Read-Host "Press Enter to close" | Out-Null }
        exit 1
    }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath)
    $Thumbprint = $cert.Thumbprint
}

$Thumbprint = $Thumbprint.Trim().ToUpperInvariant()

$needsAdmin = $false
foreach ($storeName in @("Root", "TrustedPublisher")) {
    if (Test-Path -LiteralPath "Cert:\LocalMachine\$storeName\$Thumbprint") {
        $needsAdmin = $true
    }
}

if ($needsAdmin) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host "Requesting Administrator privileges to remove certificate from LocalMachine stores..." -ForegroundColor Yellow
        $argList = @(
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", "`"$PSCommandPath`"",
            "-Thumbprint", $Thumbprint,
            "-PauseOnExit"
        )
        $proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru
        exit $proc.ExitCode
    }
}

$removedCount = 0
foreach ($scope in @("CurrentUser", "LocalMachine")) {
    foreach ($storeName in @("Root", "TrustedPublisher")) {
        $certItemPath = "Cert:\$scope\$storeName\$Thumbprint"
        if (Test-Path -LiteralPath $certItemPath) {
            Remove-Item -LiteralPath $certItemPath -Force
            Write-Host "[REMOVED] $certItemPath" -ForegroundColor Green
            $removedCount++
        }
    }
}

if ($removedCount -eq 0) {
    Write-Host "No matching certificate ($Thumbprint) was found in User or LocalMachine stores." -ForegroundColor Yellow
} else {
    Write-Host ""
    Write-Host "Successfully removed $removedCount certificate store entry/entries." -ForegroundColor Cyan
}

if ($PauseOnExit) {
    Write-Host ""
    Read-Host "Press Enter to close" | Out-Null
}
