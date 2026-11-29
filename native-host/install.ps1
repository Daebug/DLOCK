<#
.SYNOPSIS
Installs (or with -Uninstall removes) DLOCK's browser helper for Chrome and Brave, for the
current Windows user only. No administrator rights needed.

.DESCRIPTION
Builds dlock-native-host.exe, copies it to %LOCALAPPDATA%\DLOCK\native-host, writes its
native messaging manifest there (only DLOCK's extension may start it) and registers the manifest
under HKCU\Software\Google\Chrome\NativeMessagingHosts. Brave reads the same key (Chromium's
fallback; KeePassXC registers Brave there too).

Run again after changing native-host/ (close the extension's popup first: a running helper
can't be replaced).
#>
param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$HostName = 'io.github.daebug.dlock'
# Fixed by the "key" in extension/manifest.json.
$ExtensionId = 'hnmgbkkfgggnognnmjieccofhalohpke'
$TargetDir = Join-Path $env:LOCALAPPDATA 'DLOCK\native-host'
$RegistryKey = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName"

if ($Uninstall) {
    if (Test-Path $RegistryKey) { Remove-Item $RegistryKey }
    if (Test-Path $TargetDir) { Remove-Item $TargetDir -Recurse }
    Write-Host 'DLOCK browser helper removed.'
    return
}

$RepoRoot = Split-Path $PSScriptRoot -Parent
cargo build --release -p dlock-native-host --manifest-path (Join-Path $RepoRoot 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw 'Building dlock-native-host failed (see above).' }

New-Item -ItemType Directory -Force $TargetDir | Out-Null
Copy-Item (Join-Path $RepoRoot 'target\release\dlock-native-host.exe') $TargetDir -Force

$Manifest = [ordered]@{
    name            = $HostName
    description     = 'DLOCK password manager'
    path            = 'dlock-native-host.exe'
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$ManifestPath = Join-Path $TargetDir "$HostName.json"
# UTF-8 without a byte-order mark: Windows PowerShell 5.1's own UTF-8 writer adds one.
[IO.File]::WriteAllText($ManifestPath, ($Manifest | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))

New-Item -Path $RegistryKey -Force | Out-Null
Set-Item -Path $RegistryKey -Value $ManifestPath

Write-Host "DLOCK browser helper installed in $TargetDir"
Write-Host "Extension ID: $ExtensionId"
