<#
.SYNOPSIS
  Install the x2x test corpus on a TEST VM (golden x86 or oracle x64). Never on a customer PC.

.DESCRIPTION
  Runs as a 32-bit process (relaunches itself under SysWOW64 PowerShell on x64), so
  every file and registry write lands exactly where a 32-bit installer's would. On the
  x64 oracle that *is* the ground truth for the conversion (docs/CORPUS.md).

  Synthetic part (always): one of each mechanism x2x must carry: files in Program
  Files / Common Files / System32 / ProgramData, a self-registering COM DLL (regsvr32),
  a real 32-bit service, a scheduled task, Run entries (machine and user), Uninstall,
  App Paths, file association, environment variables (machine and user), a 32-bit
  ODBC DSN, a firewall rule, shortcuts, a printer queue, and registry values of
  every type including an 8.3 path and a binary blob that mentions a path.

  -RealApps adds a few common 32-bit installers downloaded from their vendors
  (7-Zip, Notepad++, VLC, PuTTY, VC++ 2015-2022 x86). Their hashes are recorded,
  not pinned: install the same day on both VMs.

  Output: C:\x2x-fixtures\corpus-install.json; exit code = number of failed steps.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Install-X2XCorpus.ps1 -IAcknowledgeThisIsATestVM
#>
[CmdletBinding()]
param(
    [switch]$IAcknowledgeThisIsATestVM,
    [switch]$RealApps,
    [string[]]$Skip = @(),
    [string]$OutFile = "$env:SystemDrive\x2x-fixtures\corpus-install.json"
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'corpus-common.ps1')

if (-not $IAcknowledgeThisIsATestVM) { throw 'Test VMs only. Re-run with -IAcknowledgeThisIsATestVM.' }
$fwd = @('-IAcknowledgeThisIsATestVM', '-OutFile', $OutFile)
if ($RealApps) { $fwd += '-RealApps' }
if ($Skip.Count) { $fwd += @('-Skip', ($Skip -join ',')) }
if (Invoke-X2XAs32Bit -ScriptPath $PSCommandPath -Arguments $fwd) { exit $LASTEXITCODE }
if (-not (Test-X2XIsAdmin)) { throw 'Run from an elevated PowerShell.' }
$Skip = @($Skip | ForEach-Object { $_ -split ',' } | Where-Object { $_ })

$bin = Join-Path $PSScriptRoot 'bin'
$S = Get-X2XCorpusSpec
$results = New-Object System.Collections.ArrayList

function Step([string]$Id, [scriptblock]$Body) {
    if ($Skip -contains $Id) { [void]$results.Add([ordered]@{ id = $Id; ok = $null; skipped = $true }); Write-Host "skip  $Id"; return }
    try { & $Body; [void]$results.Add([ordered]@{ id = $Id; ok = $true }); Write-Host "ok    $Id" }
    catch { [void]$results.Add([ordered]@{ id = $Id; ok = $false; error = "$_" }); Write-Host "FAIL  ${Id}: $_" }
}
function Native([string]$Exe, [string[]]$A) {
    & $Exe @A | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$Exe exited $LASTEXITCODE" }
}
function RegKey([string]$Path) { if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null } }
function RegVal([string]$Path, [string]$Name, $Value, [string]$Type = 'String') {
    RegKey $Path
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

Write-Host ("x2x corpus install: {0}-bit process on {1}-bit Windows, target {2}" -f
    ([IntPtr]::Size * 8), $(if ([Environment]::Is64BitOperatingSystem) { 64 } else { 32 }), $S.Dir)

Step 'files' {
    foreach ($d in $S.Dir, $S.Common, $S.Data) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    Copy-Item -Force (Join-Path $bin 'x2xcorpus32.exe') $S.Exe
    Copy-Item -Force (Join-Path $bin 'x2xcorpus32.dll') $S.Dll
    Copy-Item -Force (Join-Path $bin 'x2xcorpus32.dll') $S.SharedDll
    Copy-Item -Force (Join-Path $bin 'x2xcorpus32.exe') $S.Sys32Exe
    Set-Content -Encoding ASCII -Path (Join-Path $S.Data 'config.ini') -Value @(
        '[paths]', "install=$($S.Dir)", "short=$((Get-X2XCorpusSpec).ShortDir)", "shared=$($S.SharedDll)")
    $out = & $S.Exe
    if ($LASTEXITCODE -ne 0 -or "$out" -notmatch 'x2xcorpus32 ok') { throw "corpus exe didn't run: $out" }
}
$S = Get-X2XCorpusSpec      # the short name exists now

Step 'com' { Native 'regsvr32.exe' @('/s', $S.Dll) }

Step 'vendor-key' {
    RegVal $S.VendorKey 'InstallDir' ($S.Dir + '\')
    RegVal $S.VendorKey 'DataDir' '%ProgramData%\x2x Corpus' 'ExpandString'
    RegVal $S.VendorKey 'Plugins' @((Join-Path $S.Dir 'plugins\a.dll'), '%CommonProgramFiles%\x2x Corpus\shared.dll') 'MultiString'
    RegVal $S.VendorKey 'ShortExe' (Join-Path $S.ShortDir 'x2xcorpus32.exe')
    RegVal $S.VendorKey 'Blob' ([byte[]](@(1, 0) + [Text.Encoding]::Unicode.GetBytes($S.Exe) + @(0, 0))) 'Binary'
    RegVal $S.VendorKey 'Version' 0x01020304 'DWord'
}

Step 'uninstall' {
    RegVal $S.UninstKey 'DisplayName' 'x2x Corpus'
    RegVal $S.UninstKey 'Publisher' 'x2x Test Corp'
    RegVal $S.UninstKey 'DisplayVersion' '1.2.3.4'
    RegVal $S.UninstKey 'InstallLocation' ($S.Dir + '\')
    RegVal $S.UninstKey 'UninstallString' $S.UninstallString
    RegVal $S.UninstKey 'DisplayIcon' ($S.Exe + ',0')
    RegVal $S.UninstKey 'NoModify' 1 'DWord'
}

Step 'app-paths' {
    RegVal $S.AppPathKey '(default)' $S.Exe
    RegVal $S.AppPathKey 'Path' $S.Dir
}

Step 'run' { RegVal $S.RunKey 'X2XCorpus' $S.RunValue }

Step 'file-assoc' {
    RegVal 'HKLM:\SOFTWARE\Classes\.x2xc' '(default)' 'X2XCorpus.Document'
    RegVal 'HKLM:\SOFTWARE\Classes\X2XCorpus.Document' '(default)' 'x2x corpus document'
    RegVal 'HKLM:\SOFTWARE\Classes\X2XCorpus.Document\DefaultIcon' '(default)' ($S.Exe + ',0')
    RegVal 'HKLM:\SOFTWARE\Classes\X2XCorpus.Document\shell\open\command' '(default)' $S.OpenCommand
}

Step 'environment' {
    $envKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    RegVal $envKey 'X2X_CORPUS_HOME' $S.Dir
    # PATH keeps its REG_EXPAND_SZ type ([Environment]::SetEnvironmentVariable would turn it into REG_SZ)
    $raw = (Get-Item $envKey).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if (($raw -split ';') -notcontains $S.Dir) { RegVal $envKey 'Path' ($raw.TrimEnd(';') + ';' + $S.Dir) 'ExpandString' }
}

Step 'service' {
    if (Get-Service $S.Service -ErrorAction SilentlyContinue) { Native 'sc.exe' @('delete', $S.Service); Start-Sleep 2 }
    New-Service -Name $S.Service -BinaryPathName $S.ServiceCmd -DisplayName 'x2x corpus service' -StartupType Manual | Out-Null
    Start-Service $S.Service
    (Get-Service $S.Service).WaitForStatus('Running', '00:00:20')
    Stop-Service $S.Service
}

Step 'task' {
    $a = New-ScheduledTaskAction -Execute $S.Exe -Argument $S.TaskArgs -WorkingDirectory $S.Dir
    $t = New-ScheduledTaskTrigger -Daily -At 3am
    $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskPath $S.TaskPath -TaskName $S.TaskName -Action $a -Trigger $t -Principal $p -Force | Out-Null
}

Step 'odbc' {
    Get-OdbcDsn -Name $S.Dsn -DsnType System -Platform '32-bit' -ErrorAction SilentlyContinue | Remove-OdbcDsn
    Add-OdbcDsn -Name $S.Dsn -DriverName 'SQL Server' -DsnType System -Platform '32-bit' `
        -SetPropertyValue @('Server=x2x-corpus-nonexistent', 'Database=corpus', 'Description=x2x corpus DSN')
}

Step 'firewall' {
    Get-NetFirewallRule -DisplayName $S.FwRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $S.FwRule -Direction Inbound -Action Allow -Program $S.Exe -Profile Any | Out-Null
}

Step 'shortcuts' {
    $sh = New-Object -ComObject WScript.Shell
    foreach ($l in $S.LnkDesktop, $S.LnkStart) {
        New-Item -ItemType Directory -Force -Path (Split-Path $l) | Out-Null
        $k = $sh.CreateShortcut($l)
        $k.TargetPath = $S.Exe; $k.Arguments = '--log "' + (Join-Path $S.Data 'lnk.log') + '"'
        $k.WorkingDirectory = $S.Dir; $k.IconLocation = $S.Exe + ',0'
        $k.Save()
    }
}

Step 'printer' {
    if (-not (Get-Printer -Name $S.Printer -ErrorAction SilentlyContinue)) {
        Add-Printer -Name $S.Printer -DriverName 'Microsoft Print To PDF' -PortName 'PORTPROMPT:'
    }
}

Step 'user' {
    RegVal $S.UserKey 'LastFile' (Join-Path $S.Dir 'sample.x2xc')
    RegVal $S.UserKey 'Home' '%ProgramFiles%\x2x Corpus' 'ExpandString'
    RegVal 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'X2XCorpusUser' $S.RunValue
    RegVal 'HKCU:\Environment' 'X2X_CORPUS_USER' '%USERPROFILE%\x2x Corpus' 'ExpandString'
}

$apps = New-Object System.Collections.ArrayList
if ($RealApps) {
    $dl = Join-Path $env:TEMP 'x2x-corpus-dl'
    New-Item -ItemType Directory -Force -Path $dl | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    $list = @(
        @{ id = '7zip';      url = 'https://www.7-zip.org/a/7z2409.msi'; args = '/qn /norestart' },
        @{ id = 'notepadpp'; url = 'https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7.1/npp.8.7.1.Installer.exe'; args = '/S' },
        @{ id = 'vlc';       url = 'https://get.videolan.org/vlc/3.0.21/win32/vlc-3.0.21-win32.exe'; args = '/L=1033 /S' },
        @{ id = 'putty';     url = 'https://the.earth.li/~sgtatham/putty/0.81/w32/putty-0.81-installer.msi'; args = '/qn /norestart' },
        @{ id = 'vcredist';  url = 'https://aka.ms/vs/17/release/vc_redist.x86.exe'; args = '/install /quiet /norestart' }
    )
    foreach ($a in $list) {
        $r = [ordered]@{ id = $a.id; url = $a.url }
        try {
            $f = Join-Path $dl ([IO.Path]::GetFileName(([Uri]$a.url).AbsolutePath))
            Invoke-WebRequest -UseBasicParsing -Uri $a.url -OutFile $f
            $r.sha256 = (Get-FileHash -Algorithm SHA256 $f).Hash.ToLowerInvariant()
            if ($f -like '*.msi') { $p = Start-Process msiexec.exe -ArgumentList "/i `"$f`" $($a.args)" -Wait -PassThru }
            else { $p = Start-Process $f -ArgumentList $a.args -Wait -PassThru }
            $r.exit = $p.ExitCode
            $r.ok = ($p.ExitCode -in 0, 3010)
        } catch { $r.ok = $false; $r.error = "$_" }
        [void]$apps.Add($r)
        Write-Host ("{0,-5} app {1} {2}" -f $(if ($r.ok) { 'ok' } else { 'FAIL' }), $a.id, $(if ($r.Contains('exit')) { "exit $($r.exit)" } else { $r.error }))
    }
}

$failed = @($results | Where-Object { $_.ok -eq $false }).Count
$doc = [ordered]@{
    schema = 'x2x.corpus-install'; version = 1
    computer = $env:COMPUTERNAME
    os_bits = $(if ([Environment]::Is64BitOperatingSystem) { 64 } else { 32 })
    process_bits = [IntPtr]::Size * 8
    install_dir = $S.Dir; short_dir = $S.ShortDir
    steps = $results; real_apps = $apps; failed = $failed
}
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
$doc | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 -Path $OutFile
Write-Host "wrote $OutFile; $failed failed step(s)"
exit $failed
