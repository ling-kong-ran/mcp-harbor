param([string]$ConfigPath)
$ErrorActionPreference = 'Stop'
$nativeInstallRoot = Split-Path -Parent $PSScriptRoot
$nativeConfigPath = Join-Path $nativeInstallRoot 'config.json'
if ($ConfigPath) { $nativeConfigPath = [IO.Path]::GetFullPath($ConfigPath); $nativeInstallRoot = Split-Path -Parent $nativeConfigPath }
$nativeRoot = Join-Path $nativeInstallRoot 'native'
try {
    $nativeConfig = Get-Content -LiteralPath $nativeConfigPath -Raw | ConvertFrom-Json
    $mediaSettingsPath = Join-Path $nativeRoot 'media-tools.json'
    if (Test-Path -LiteralPath $mediaSettingsPath) {
        $mediaSettings = Get-Content -LiteralPath $mediaSettingsPath -Raw | ConvertFrom-Json
        $nativeConfig.native | Add-Member -MemberType NoteProperty -Name media_tools -Value $mediaSettings -Force
    }
    $nativeBlocked = @('0.0.0.0/2','64.0.0.0/3','96.0.0.0/6','100.0.0.0/10','100.128.0.0/9','101.0.0.0/8','102.0.0.0/7','104.0.0.0/5','112.0.0.0/5','120.0.0.0/6','124.0.0.0/7','126.0.0.0/8','128.0.0.0/1','::/1','8000::/1')
    $strictBlocked = @('0.0.0.0/2','64.0.0.0/3','96.0.0.0/4','112.0.0.0/5','120.0.0.0/6','124.0.0.0/7','126.0.0.0/8','128.0.0.0/1','::/1','8000::/1')
    $nativePrograms = @{godot=$nativeConfig.native.godot_executable;blender=$nativeConfig.native.blender_executable;go=$nativeConfig.native.go_executable;vroid=$nativeConfig.native.vroid_executable;unity=$nativeConfig.native.unity_executable;'unity-cli'=$nativeConfig.native.unity_cli_executable;unreal=$nativeConfig.native.unreal_executable;'unreal-cmd'=$nativeConfig.native.unreal_cmd_executable}
    foreach ($mediaName in @('python','node','ffmpeg','ffprobe','chromium')) {
        $mediaValue = $nativeConfig.native.media_tools.($mediaName + '_executable')
        if ($mediaValue) { $nativePrograms['media-' + $mediaName] = $mediaValue }
    }
    foreach ($nativeProperty in $nativeConfig.native.server_executables.PSObject.Properties) {
        if ($nativeProperty.Name -notmatch '^[a-z0-9][a-z0-9_-]{0,63}$') { throw 'Invalid project id.' }
        $nativePrograms['server-' + $nativeProperty.Name] = $nativeProperty.Value
    }
    function Resolve-CanonicalPath([string]$path) {
        $full = [IO.Path]::GetFullPath($path)
        $cur = $full
        $tail = @()
        while ($cur -and $cur -ne [IO.Path]::GetPathRoot($cur)) {
            if (Test-Path -LiteralPath $cur) {
                $item = Get-Item -LiteralPath $cur -Force
                if ($item.LinkType -and $item.Target) {
                    $target = if ($item.Target -is [Array]) { $item.Target[0] } else { [string]$item.Target }
                    if (-not [IO.Path]::IsPathRooted($target)) { $target = Join-Path (Split-Path -Parent $cur) $target }
                    $joined = $target
                    foreach ($seg in $tail) { $joined = Join-Path $joined $seg }
                    return Resolve-CanonicalPath $joined
                }
            }
            $tail = ,([IO.Path]::GetFileName($cur)) + $tail
            $cur = Split-Path -Parent $cur
        }
        return $full
    }
    function Resolve-IsolatedTestPython([string]$configured) {
        if (-not $configured) { return $null }
        $target = Resolve-CanonicalPath $configured
        $venvRoot = $null
        if ((Test-Path -LiteralPath (Join-Path $target 'pyvenv.cfg') -PathType Leaf)) { $venvRoot = $target }
        elseif ((Test-Path -LiteralPath (Join-Path (Split-Path -Parent $target) 'pyvenv.cfg') -PathType Leaf)) { $venvRoot = Split-Path -Parent $target }
        elseif ((Test-Path -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $target)) 'pyvenv.cfg') -PathType Leaf)) { $venvRoot = Split-Path -Parent (Split-Path -Parent $target) }
        if ($venvRoot) {
            $homeLine = Get-Content -LiteralPath (Join-Path $venvRoot 'pyvenv.cfg') | Where-Object { $_ -match '^\s*home\s*=' } | Select-Object -First 1
            if (-not $homeLine) { throw 'Virtual environment pyvenv.cfg is missing home.' }
            $baseDir = Resolve-CanonicalPath (($homeLine -split '=', 2)[1].Trim())
            $srcExe = Join-Path $baseDir 'python.exe'
        } else {
            $baseDir = Split-Path -Parent $target
            $srcExe = if ([IO.Path]::GetFileName($target) -ieq 'python-local-gpu.exe') { Join-Path $baseDir 'python.exe' } else { $target }
        }
        if (-not (Test-Path -LiteralPath $srcExe -PathType Leaf)) { throw 'Base Python executable is missing.' }
        $isoExe = Resolve-CanonicalPath (Join-Path $baseDir 'python-local-gpu.exe')
        if (-not (Test-Path -LiteralPath $isoExe -PathType Leaf) -or ((Get-FileHash -LiteralPath $srcExe -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $isoExe -Algorithm SHA256).Hash)) {
            Copy-Item -LiteralPath $srcExe -Destination $isoExe -Force
        }
        return $isoExe
    }
    foreach ($proj in @($nativeConfig.native.projects)) {
        if (-not $proj -or -not $proj.allow_tests) { continue }
        $pidVal = [string]$proj.id
        if ($pidVal -notmatch '^[a-z0-9][a-z0-9_-]{0,63}$') { throw 'Invalid project id.' }
        $testPy = if ($proj.test_python) { [string]$proj.test_python } else { [string]$nativeConfig.native.default_test_python }
        if ($testPy) { $nativePrograms['test-' + $pidVal] = Resolve-IsolatedTestPython $testPy }
    }
    foreach ($nativeEngine in $nativePrograms.Keys) {
        if (-not $nativePrograms[$nativeEngine]) { continue }
        $nativeExe = Resolve-CanonicalPath $nativePrograms[$nativeEngine]
        $remoteBlock = $nativeBlocked
        if ($nativeEngine -like 'test-*') {
            if (-not (Test-Path -LiteralPath $nativeExe -PathType Leaf)) { throw 'Isolated test Python executable is missing.' }
            if ([IO.Path]::GetFileName($nativeExe) -ine 'python-local-gpu.exe') { throw 'Refusing to change network policy for a normal Python executable.' }
            $remoteBlock = $strictBlocked
        } elseif ($nativeEngine -like 'media-*') {
            $mediaRoot = [IO.Path]::GetFullPath($nativeConfig.native.media_tools.root).TrimEnd('\','/')
            if ([IO.Path]::GetFileName($mediaRoot) -ne 'LocalGpuMedia' -or -not $nativeExe.StartsWith($mediaRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Media tools must be dedicated copies in LocalGpuMedia.' }
            if (-not (Test-Path -LiteralPath $nativeExe -PathType Leaf)) { throw 'Managed media executable is missing.' }
            if ($nativeEngine -eq 'media-chromium') {
                if ([IO.Path]::GetFileName($nativeExe) -notin @('headless_shell.exe','chrome-headless-shell.exe')) { throw 'Expected dedicated Chromium headless shell.' }
            } elseif ($nativeExe -ne (Join-Path $mediaRoot ($nativeEngine.Substring(6) + '.exe'))) { throw 'Unexpected media executable path.' }
        } elseif ($nativeEngine -like 'server-*') {
            $nativeExpectedServer = [IO.Path]::GetFullPath((Join-Path $nativeRoot ('servers\' + $nativeEngine.Substring(7) + '.exe')))
            if ($nativeExe -ne $nativeExpectedServer) { throw 'Invalid managed game-server path.' }
        } else {
            if (-not (Test-Path -LiteralPath $nativeExe -PathType Leaf)) { throw 'Managed renderer/compiler executable is missing.' }
            if ([IO.Path]::GetFileName($nativeExe) -notin @('Godot-LocalGpu.exe','blender-local-gpu.exe','go-local-gpu.exe','VRoidStudio-LocalGpu.exe','Unity-LocalGpu.exe','unity-cli-local-gpu.exe','UnrealEditor-LocalGpu.exe','UnrealEditor-Cmd-LocalGpu.exe')) { throw 'Refusing to change network policy for a normal application executable.' }
        }
        $nativeRuleName = 'LocalGpuBridge-' + $nativeEngine + '-Private'
        $nativeOldRule = Get-NetFirewallRule -Name $nativeRuleName -ErrorAction SilentlyContinue
        if ($nativeOldRule) { $nativeOldRule | Remove-NetFirewallRule }
        New-NetFirewallRule -Name $nativeRuleName -DisplayName ('Local GPU Bridge - ' + $nativeEngine + ' - block external network') -Direction Outbound -Program $nativeExe -Action Block -Enabled True -Profile Any -Protocol Any -RemoteAddress $remoteBlock | Out-Null
    }
    New-Item -ItemType Directory -Path $nativeRoot -Force | Out-Null
    @{ok=$true;completed_at=(Get-Date).ToUniversalTime().ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $nativeRoot 'privacy-setup.json') -Encoding utf8
} catch {
    New-Item -ItemType Directory -Path $nativeRoot -Force | Out-Null
    ($_ | Format-List * -Force | Out-String) | Set-Content -LiteralPath (Join-Path $nativeRoot 'privacy-setup-error.txt') -Encoding utf8
    @{ok=$false;message='Windows could not install renderer firewall rules. Run this setup as administrator.'} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $nativeRoot 'privacy-setup.json') -Encoding utf8
    exit 1
}
