# Build Hogg Legal for Windows and package a zip + Inno Setup installer.
# Run on Windows with Rust (MSVC toolchain) installed.
# Signing runs only when WINDOWS_SIGNING_CERT / WINDOWS_SIGNING_PASSWORD are set.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")

rustup target add x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc

New-Item -ItemType Directory -Force dist\windows | Out-Null
Copy-Item target\x86_64-pc-windows-msvc\release\hogg-legal.exe dist\windows\
Copy-Item LICENSE, README.md dist\windows\
@"
@echo off
"%~dp0hogg-legal.exe" serve --open
"@ | Set-Content dist\windows\HoggLegal.bat

if ($env:WINDOWS_SIGNING_CERT) {
    signtool sign /f $env:WINDOWS_SIGNING_CERT /p $env:WINDOWS_SIGNING_PASSWORD `
        /tr http://timestamp.digicert.com /td sha256 /fd sha256 `
        dist\windows\hogg-legal.exe
    Write-Host "Signed hogg-legal.exe"
} else {
    Write-Host "WARNING: unsigned build. Set WINDOWS_SIGNING_CERT to sign."
}

Compress-Archive -Force -Path dist\windows\* `
    -DestinationPath dist\HoggLegal-1.0.1-windows.zip

$iscc = Get-Command iscc -ErrorAction SilentlyContinue
if ($iscc) {
    iscc packaging\windows\hogg-legal.iss
    Write-Host "Built dist\HoggLegal-1.0.1-setup.exe"
} else {
    Write-Host "Inno Setup not found; zip only. Install Inno Setup for the installer."
}
Write-Host "Built dist\HoggLegal-1.0.1-windows.zip"
