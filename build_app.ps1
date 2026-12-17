# build_app.ps1 - Package AEGIS NIDS into a standalone Windows distribution.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "Building AEGIS_NIDS via PyInstaller..."
& "$root\venv\Scripts\python.exe" -m PyInstaller --noconfirm "$root\aegis_nids.spec"

$iscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
if ($iscc) {
    Write-Host "Compiling Windows installer via Inno Setup..."
    & $iscc.Source "$root\installer\aegis_nids.iss"
} else {
    Write-Host "PyInstaller bundle ready at $root\dist\AEGIS_NIDS\"
    Write-Host "Note: Inno Setup (iscc.exe) not found; skipping .exe installer creation."
}
