<#
.SYNOPSIS
  Build the x2x WinPE x64 boot ISO (optionally also a USB stick) with the Windows ADK.

.DESCRIPTION
  # UNTESTED-ON-WINDOWS (TR-005)
  Needs: Windows 10/11 x64, an elevated Windows PowerShell 5.1, the Windows ADK
  ("Deployment Tools") and the matching "Windows PE add-on". Downloads the
  Python embeddable package and wimlib, pinned by SHA-256 in tools\package\pins.json,
  unless you pass -PythonZip / -WimlibZip.

  What goes on the image (X:\x2x):
    python\    Python embeddable (amd64), path file pointing at ..\app
    app\x2x\   the x2x package from this checkout
    wimlib\    wimlib-imagex.exe + libwim-15.dll (applies install.wim/esd)
    x2x.cmd    'x2x <command>' launcher (on PATH)
  Optional components: WMI, NetFX, Scripting, PowerShell, StorageWMI,
  DismCmdlets, SecureStartup (manage-bde for the BitLocker check),
  EnhancedStorage, FMAPI. Scratch space 512 MB.

  Output: <OutDir>\x2x-winpe-amd64.iso and x2x-winpe-amd64.iso.sha256.
  The working folder <OutDir>\pe-amd64 is recreated on every run (only if it
  carries this script's marker file).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\winpe\Build-X2XWinPE.ps1 -OutDir C:\x2x-build

.EXAMPLE
  # also write a USB stick (E: is WIPED)
  powershell -ExecutionPolicy Bypass -File tools\winpe\Build-X2XWinPE.ps1 -Usb E: -IUnderstandUsbIsWiped

.EXAMPLE
  # add an x64 storage driver (e.g. a RAID/NVMe controller the inbox drivers don't cover)
  powershell -ExecutionPolicy Bypass -File tools\winpe\Build-X2XWinPE.ps1 -Drivers C:\drivers\iaStorAC
#>
[CmdletBinding()]
param(
    [string]$OutDir = "$env:SystemDrive\x2x-build",
    [string]$PythonZip,
    [string]$WimlibZip,
    [string[]]$Drivers = @(),
    [string]$Usb,
    [switch]$IUnderstandUsbIsWiped,
    [string]$Language = 'en-us'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$t0 = Get-Date
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$marker = '.x2x-winpe-work'

function Say([string]$m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    Say ("> {0} {1}" -f $Exe, ($Arguments -join ' '))
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with exit code $LASTEXITCODE" }
}

function Invoke-AdkCmd {
    # copype/MakeWinPEMedia need the variables DandISetEnv.bat sets
    param([string]$CommandLine)
    Say "> (ADK env) $CommandLine"
    & cmd.exe /c "call `"$script:setenv`" >nul && $CommandLine"
    if ($LASTEXITCODE -ne 0) { throw "ADK command failed ($LASTEXITCODE): $CommandLine" }
}

function Get-Pinned {
    param([object]$Spec, [string]$Local, [string]$CacheDir)
    if ($Local) {
        $path = (Resolve-Path $Local).Path
    } else {
        New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
        $path = Join-Path $CacheDir ([IO.Path]::GetFileName(([Uri]$Spec.url).AbsolutePath))
        if (-not (Test-Path $path)) {
            Say "downloading $($Spec.url)"
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -UseBasicParsing -Uri $Spec.url -OutFile "$path.part"
            Move-Item -Force "$path.part" $path
        }
    }
    $h = (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
    if ($h -ne $Spec.sha256) {
        throw "SHA-256 mismatch for ${path}: expected $($Spec.sha256), got $h. Delete it and retry, or check pins.json."
    }
    Say "verified $path"
    return $path
}

# --- preflight -------------------------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (DISM needs administrator rights).'
}
if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess) {
    throw 'Run this from 64-bit PowerShell on 64-bit Windows.'
}
if ($Usb -and -not $IUnderstandUsbIsWiped) {
    throw "-Usb $Usb would WIPE that drive. Add -IUnderstandUsbIsWiped if that's what you want."
}

$kits = $null
foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots', 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots') {
    $p = Get-ItemProperty -Path $k -Name KitsRoot10 -ErrorAction SilentlyContinue
    if ($p) { $kits = $p.KitsRoot10; break }
}
if (-not $kits) { throw 'Windows ADK not found (no KitsRoot10). Install the ADK (Deployment Tools) and the WinPE add-on.' }
$adk = Join-Path $kits 'Assessment and Deployment Kit'
$script:setenv = Join-Path $adk 'Deployment Tools\DandISetEnv.bat'
$peRoot = Join-Path $adk 'Windows Preinstallation Environment'
$ocs = Join-Path $peRoot 'amd64\WinPE_OCs'
foreach ($f in $script:setenv, (Join-Path $peRoot 'copype.cmd'), $ocs) {
    if (-not (Test-Path $f)) { throw "ADK piece missing: $f (install the Deployment Tools and the WinPE add-on)" }
}
Say "ADK: $adk"

$pins = Get-Content -Raw (Join-Path $repo 'tools\package\pins.json') | ConvertFrom-Json
$cache = Join-Path $OutDir 'cache'
$pyZip = Get-Pinned -Spec $pins.python.files.amd64 -Local $PythonZip -CacheDir $cache
$wimZip = Get-Pinned -Spec $pins.wimlib.files.amd64 -Local $WimlibZip -CacheDir $cache

# --- working copy --------------------------------------------------------------------------
$work = Join-Path $OutDir 'pe-amd64'
$mount = Join-Path $work 'mount'
$mounted = & dism.exe /English /Get-MountedImageInfo | Select-String -SimpleMatch $mount
if ($mounted) { throw "$mount is still mounted from an earlier run. Run: dism /Unmount-Image /MountDir:`"$mount`" /Discard" }
if (Test-Path $work) {
    if (-not (Test-Path (Join-Path $work $marker))) { throw "$work exists and wasn't made by this script; move it away first." }
    Say "removing previous $work"
    Remove-Item -Recurse -Force $work
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Invoke-AdkCmd "copype amd64 `"$work`""
New-Item -ItemType File -Force -Path (Join-Path $work $marker) | Out-Null
$bootWim = Join-Path $work 'media\sources\boot.wim'
if (-not (Test-Path $bootWim)) { throw "copype produced no $bootWim" }

# --- customize boot.wim ------------------------------------------------------------------------
Invoke-Native dism.exe @('/English', '/Mount-Image', "/ImageFile:$bootWim", '/Index:1', "/MountDir:$mount")
$commit = $false
try {
    foreach ($oc in 'WinPE-WMI', 'WinPE-NetFX', 'WinPE-Scripting', 'WinPE-PowerShell', 'WinPE-StorageWMI',
                    'WinPE-DismCmdlets', 'WinPE-SecureStartup', 'WinPE-EnhancedStorage', 'WinPE-FMAPI') {
        Invoke-Native dism.exe @('/English', "/Image:$mount", '/Add-Package', "/PackagePath:$(Join-Path $ocs "$oc.cab")")
        $lp = Join-Path $ocs "$Language\${oc}_$Language.cab"
        if (Test-Path $lp) { Invoke-Native dism.exe @('/English', "/Image:$mount", '/Add-Package', "/PackagePath:$lp") }
    }
    foreach ($d in $Drivers) {
        Invoke-Native dism.exe @('/English', "/Image:$mount", '/Add-Driver', "/Driver:$d", '/Recurse')
    }
    Invoke-Native dism.exe @('/English', "/Image:$mount", '/Set-ScratchSpace:512')

    $x = Join-Path $mount 'x2x'
    New-Item -ItemType Directory -Force -Path $x | Out-Null
    Expand-Archive -Path $pyZip -DestinationPath (Join-Path $x 'python')
    $pth = Join-Path $x "python\$($pins.python.pth)"
    $lines = @(Get-Content $pth | Where-Object { $_ -and -not $_.StartsWith('#') }) + '..\app'
    Set-Content -Path $pth -Value $lines -Encoding ASCII

    $app = Join-Path $x 'app'
    New-Item -ItemType Directory -Force -Path $app | Out-Null
    Copy-Item -Recurse -Path (Join-Path $repo 'x2x') -Destination $app
    Get-ChildItem -Path $app -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force

    $tmp = Join-Path $OutDir 'wimlib-unpacked'
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
    Expand-Archive -Path $wimZip -DestinationPath $tmp
    $wl = Join-Path $x 'wimlib'
    New-Item -ItemType Directory -Force -Path $wl | Out-Null
    Get-ChildItem -Path $tmp -Recurse -File | Where-Object { $_.Name -match '^(wimlib-imagex\.exe|libwim-\d+\.dll|COPYING.*|README.*)$' } |
        ForEach-Object { Copy-Item $_.FullName $wl }
    if (-not (Test-Path (Join-Path $wl 'wimlib-imagex.exe'))) { throw 'wimlib-imagex.exe not found in the wimlib zip' }
    Remove-Item -Recurse -Force $tmp

    Set-Content -Path (Join-Path $x 'x2x.cmd') -Encoding ASCII -Value @(
        '@echo off',
        '"%~dp0python\python.exe" -m x2x %*'
    )
    $rev = 'unknown'
    try { $rev = (& git -C $repo rev-parse --short HEAD 2>$null) } catch { }
    Set-Content -Path (Join-Path $x 'BUILD.txt') -Encoding ASCII -Value @(
        "x2x WinPE amd64, built $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) from commit $rev",
        "Python $($pins.python.version) embeddable, wimlib $($pins.wimlib.version)",
        "ADK: $adk"
    )
    Set-Content -Path (Join-Path $mount 'Windows\System32\startnet.cmd') -Encoding ASCII -Value @(
        'wpeinit',
        'set PATH=%PATH%;X:\x2x;X:\x2x\wimlib',
        'cls',
        'type X:\x2x\BUILD.txt',
        'echo.',
        'echo   x2x assess --root D:\ --system-partition C:\ --html X:\report.html',
        'echo   x2x --help',
        'echo.',
        'echo Drive letters differ in WinPE: "echo list vol | diskpart" shows them.',
        'echo Nothing is written to any disk unless you pass --execute and --backup-verified.',
        'echo.'
    )
    # smoke test inside the image: the packaged Python can import x2x and print its version
    & (Join-Path $x 'python\python.exe') -c "import x2x, x2x.cli; print('x2x', x2x.__version__, 'imports OK')"
    if ($LASTEXITCODE -ne 0) { throw 'packaged Python failed to import x2x' }
    $commit = $true
}
finally {
    if ($commit) { Invoke-Native dism.exe @('/English', '/Unmount-Image', "/MountDir:$mount", '/Commit') }
    else { & dism.exe /English /Unmount-Image "/MountDir:$mount" /Discard | Out-Null; Say 'image discarded after an error' }
}

# --- media ---------------------------------------------------------------------------------------
$iso = Join-Path $OutDir 'x2x-winpe-amd64.iso'
Invoke-AdkCmd "MakeWinPEMedia /ISO /F `"$work`" `"$iso`""
$hash = (Get-FileHash -Algorithm SHA256 -Path $iso).Hash.ToLowerInvariant()
Set-Content -Path "$iso.sha256" -Encoding ASCII -Value "$hash  x2x-winpe-amd64.iso"
if ($Usb) { Invoke-AdkCmd "MakeWinPEMedia /UFD /F `"$work`" $Usb" }

Say ("done in {0:hh\:mm\:ss}" -f ((Get-Date) - $t0))
Say ("ISO: {0} ({1:N0} MB) sha256 {2}" -f $iso, ((Get-Item $iso).Length / 1MB), $hash)
