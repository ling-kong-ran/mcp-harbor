param([string]$ConfigPath, [string]$FallbackPython)
$ErrorActionPreference = 'Stop'

if (-not $ConfigPath) {
    $ConfigPath = Join-Path $env:LOCALAPPDATA 'GpuMcp\config.json'
}
$ConfigPath = [IO.Path]::GetFullPath($ConfigPath)
$BaseDir = Split-Path -Parent $ConfigPath

try {
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $eng = $cfg.engines

    # Strict outbound block: allows ONLY 127.0.0.0/8 loopback; blocks all external IPv4 & IPv6.
    $strictBlocked = @(
        '0.0.0.0/2','64.0.0.0/3','96.0.0.0/4','112.0.0.0/5',
        '120.0.0.0/6','124.0.0.0/7','126.0.0.0/8','128.0.0.0/1',
        '::/1','8000::/1'
    )

    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class GpuMcpPathUtil {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);
    public static string ResolveRealPath(string path) {
        using (var h = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            if (h.IsInvalid) return System.IO.Path.GetFullPath(path);
            var sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
            if (n == 0) return System.IO.Path.GetFullPath(path);
            if (n >= sb.Capacity) { sb = new StringBuilder((int)n + 1); n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0); }
            string res = sb.ToString();
            if (res.StartsWith(@"\\?\UNC\")) return @"\\" + res.Substring(8);
            if (res.StartsWith(@"\\?\")) return res.Substring(4);
            return res;
        }
    }
}
"@

    function Resolve-RealPath([string]$p) {
        return [GpuMcpPathUtil]::ResolveRealPath([IO.Path]::GetFullPath($p))
    }

    function Resolve-RuntimeRoots([string]$configured) {
        if (-not $configured) { return @() }
        $target = [IO.Path]::GetFullPath($configured)
        if (-not (Test-Path -LiteralPath $target)) { return @() }
        $roots = New-Object System.Collections.Generic.List[string]
        $venvRoot = $null
        if (Test-Path -LiteralPath (Join-Path $target 'pyvenv.cfg') -PathType Leaf) { $venvRoot = $target }
        elseif (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $target) 'pyvenv.cfg') -PathType Leaf) { $venvRoot = Split-Path -Parent $target }
        elseif (Test-Path -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $target)) 'pyvenv.cfg') -PathType Leaf) { $venvRoot = Split-Path -Parent (Split-Path -Parent $target) }
        if ($venvRoot) {
            $roots.Add((Resolve-RealPath $venvRoot))
            $homeLine = Get-Content -LiteralPath (Join-Path $venvRoot 'pyvenv.cfg') | Where-Object { $_ -match '^\s*home\s*=' } | Select-Object -First 1
            if ($homeLine) {
                $baseDir = Resolve-RealPath (($homeLine -split '=', 2)[1].Trim())
                if (Test-Path -LiteralPath $baseDir -PathType Container) { $roots.Add($baseDir) }
            }
        } else {
            $dir = if (Test-Path -LiteralPath $target -PathType Container) { $target } else { Split-Path -Parent $target }
            $roots.Add((Resolve-RealPath $dir))
        }
        return ($roots | Select-Object -Unique)
    }

    function Test-SafeRuntimeDir([string]$dir) {
        $norm = $dir.TrimEnd('\')
        if ($norm.Length -le 3) { return $false }  # Drive root like C:\ or E:\
        $blocked = @(
            $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)},
            $env:ProgramData, $env:USERPROFILE, (Split-Path -Parent $env:USERPROFILE),
            $BaseDir
        ) | Where-Object { $_ } | ForEach-Object { ([IO.Path]::GetFullPath($_)).TrimEnd('\').ToLowerInvariant() }
        if ($blocked -contains $norm.ToLowerInvariant()) { return $false }
        return $true
    }

    $programs = @{
        godot        = $eng.godot_executable
        blender      = $eng.blender_executable
        vroid        = $eng.vroid_executable
        unity        = $eng.unity_executable
        'unity-cli'  = $eng.unity_cli_executable
        unreal       = $eng.unreal_executable
    }

    $allowedNames = @(
        'Godot-LocalGpu.exe', 'blender-local-gpu.exe', 'VRoidStudio-LocalGpu.exe',
        'Unity-LocalGpu.exe', 'unity-cli-local-gpu.exe',
        'UnrealEditor-LocalGpu.exe'
    )

    foreach ($key in $programs.Keys) {
        $rawExe = $programs[$key]
        if (-not $rawExe) { continue }
        $exe = Resolve-RealPath $rawExe
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Configured executable missing ($key): $exe" }
        $leaf = [IO.Path]::GetFileName($exe)
        if ($leaf -notin $allowedNames) {
            throw "Refusing to attach outbound block rule to regular executable ($leaf). Use dedicated *-LocalGpu.exe copy."
        }
        $ruleName = 'GpuMcp-' + $key + '-BlockExternal'
        $old = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
        if ($old) { $old | Remove-NetFirewallRule }
        New-NetFirewallRule `
            -Name $ruleName `
            -DisplayName ("GPU MCP - $key - block external network") `
            -Direction Outbound `
            -Program $exe `
            -Action Block `
            -Enabled True `
            -Profile Any `
            -Protocol Any `
            -RemoteAddress $strictBlocked | Out-Null
    }

    # Remove legacy pytest rule if present from earlier version.
    $oldPytest = Get-NetFirewallRule -Name 'GpuMcp-pytest-BlockExternal' -ErrorAction SilentlyContinue
    if ($oldPytest) { $oldPytest | Remove-NetFirewallRule }

    # Grant read-only execute (RX) to ALL APPLICATION PACKAGES (S-1-15-2-1) on configured sandbox_python runtime
    # so Windows AppContainer kernel sandboxes can execute Python even when installed in an admin-owned custom dir.
    $pyCfg = [string]$eng.sandbox_python
    if (-not $pyCfg -and $FallbackPython) {
        $pyCfg = $FallbackPython
    }
    if (-not $pyCfg) {
        $pyCmd = Get-Command python.exe -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
        if ($pyCmd) { $pyCfg = $pyCmd.Source }
    }
    foreach ($rtDir in (Resolve-RuntimeRoots $pyCfg)) {
        if ((Test-Path -LiteralPath $rtDir -PathType Container) -and (Test-SafeRuntimeDir $rtDir)) {
            & icacls.exe $rtDir /grant '*S-1-15-2-1:(OI)(CI)RX' /Q | Out-Null
        }
    }

    New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null
    @{ ok = $true; completed_at = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $BaseDir 'privacy-setup.json') -Encoding utf8
} catch {
    New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null
    ($_ | Format-List * -Force | Out-String) | Set-Content -LiteralPath (Join-Path $BaseDir 'privacy-setup-error.txt') -Encoding utf8
    @{ ok = $false; message = $_.Exception.Message } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $BaseDir 'privacy-setup.json') -Encoding utf8
    exit 1
}
