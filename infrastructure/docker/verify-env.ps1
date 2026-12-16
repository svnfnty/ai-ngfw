# Phase 1 Windows host environment verification script for AI-NGFW
$ErrorActionPreference = "Continue"

Write-Host "=== AI-NGFW Phase 1 Environment Check (Windows) ==="

$checks = @(
    @{ Name = "Git"; Cmd = { git --version } },
    @{ Name = "Node.js"; Cmd = { node --version } },
    @{ Name = "Docker"; Cmd = { docker --version } },
    @{ Name = "Docker Compose"; Cmd = { docker compose version } },
    @{ Name = "WSL Distros"; Cmd = { wsl -l -v } }
)

foreach ($item in $checks) {
    Write-Host "`n[$($item.Name)]"
    try {
        & $item.Cmd
    } catch {
        Write-Host "NOT AVAILABLE: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

$wslConfig = Join-Path $env:USERPROFILE ".wslconfig"
Write-Host "`n[.wslconfig]"
if (Test-Path $wslConfig) {
    Write-Host "Found at $wslConfig"
    Get-Content $wslConfig
} else {
    Write-Host "Missing ($wslConfig). Copy infrastructure\docker\wslconfig.example to $wslConfig" -ForegroundColor Yellow
}

$winBuild = [System.Environment]::OSVersion.Version.Build
$rdClientDll = "C:\Program Files\WSL\rdclientax.dll"
if ($winBuild -lt 22000 -and (Test-Path $rdClientDll)) {
    Write-Host "`n[Windows 10 WSLg Compatibility]"
    if (-not ("WslNativeCheck" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WslNativeCheck {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr LoadLibraryExW(string lpFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll")]
    public static extern bool FreeLibrary(IntPtr hModule);
}
'@
    }
    $handle = [WslNativeCheck]::LoadLibraryExW($rdClientDll, [IntPtr]::Zero, 0x8)
    if ($handle -eq [IntPtr]::Zero) {
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($err -eq 127) {
            Write-Host "WARNING: rdclientax.dll failed to load (ERROR_PROC_NOT_FOUND / 127 - Windows 10 GetTempPath2W incompatibility)." -ForegroundColor Yellow
            Write-Host "See docs\installation.md (Windows 10 WSLg note) to patch rdclientax.dll or set guiApplications=false in .wslconfig." -ForegroundColor Yellow
        } else {
            Write-Host "WARNING: rdclientax.dll failed to load (Win32 error $err)." -ForegroundColor Yellow
        }
    } else {
        [void][WslNativeCheck]::FreeLibrary($handle)
        Write-Host "OK: rdclientax.dll loads cleanly on Windows 10."
    }
}
