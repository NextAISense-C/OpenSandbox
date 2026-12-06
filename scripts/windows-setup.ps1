# GUI-SSH Windows Unblock & Optional Local Trust Helper
# Run in Administrator PowerShell inside the extracted dist folder:
#   powershell -ExecutionPolicy Bypass -File .\windows-setup.ps1

param(
    [switch]$SelfSign
)

$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "1. Removing Windows Mark-of-the-Web (Zone.Identifier) from executables..." -ForegroundColor Cyan
Get-ChildItem -Path $dir -Filter "*.exe" | ForEach-Object {
    Unblock-File -Path $_.FullName
    Write-Host "   Unblocked $($_.Name)"
}

if ($SelfSign) {
    Write-Host "2. Creating and trusting a local Authenticode certificate for NextAISense GUI-SSH..." -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject "CN=NextAISense GUI-SSH Local" `
        -CertStoreLocation "Cert:\LocalMachine\My"

    $storeRoot = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
    $storeRoot.Open("ReadWrite")
    $storeRoot.Add($cert)
    $storeRoot.Close()

    $storePub = New-Object System.Security.Cryptography.X509Certificates.X509Store("TrustedPublisher", "LocalMachine")
    $storePub.Open("ReadWrite")
    $storePub.Add($cert)
    $storePub.Close()

    Get-ChildItem -Path $dir -Filter "*.exe" | ForEach-Object {
        Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $cert | Out-Null
        Write-Host "   Signed $($_.Name)"
    }
}

Write-Host "Done! You can now run guissh.exe or install guisshd.exe --install." -ForegroundColor Green
