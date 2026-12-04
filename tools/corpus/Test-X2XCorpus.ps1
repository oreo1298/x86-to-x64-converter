<#
.SYNOPSIS
  Check that every corpus item works, from a 32-bit program's point of view.

.DESCRIPTION
  Run on the golden x86 VM and the x64 oracle after Install-X2XCorpus.ps1 (both must
  pass: that validates the corpus), and on a converted machine (must pass: that's
  the conversion working). Expected values come from corpus-common.ps1 and the
  current environment, so "C:\Program Files (x86)\x2x Corpus" is expected on x64
  and "C:\Program Files\x2x Corpus" on x86.

  Exercises things, not just registry presence: runs the exe, creates the COM
  object, starts/stops the service, runs the task and waits for its log line,
  resolves the shortcuts, and checks short (8.3) paths still resolve.

  Output: C:\x2x-fixtures\corpus-test.json; exit code = number of failed checks.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Test-X2XCorpus.ps1
#>
[CmdletBinding()]
param(
    [string[]]$Skip = @(),
    [string]$OutFile = "$env:SystemDrive\x2x-fixtures\corpus-test.json"
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'corpus-common.ps1')
$fwd = @('-OutFile', $OutFile)
if ($Skip.Count) { $fwd += @('-Skip', ($Skip -join ',')) }
if (Invoke-X2XAs32Bit -ScriptPath $PSCommandPath -Arguments $fwd) { exit $LASTEXITCODE }
if (-not (Test-X2XIsAdmin)) { throw 'Run from an elevated PowerShell.' }
$Skip = @($Skip | ForEach-Object { $_ -split ',' } | Where-Object { $_ })

$S = Get-X2XCorpusSpec
$results = New-Object System.Collections.ArrayList

function Check([string]$Id, [scriptblock]$Body) {
    if ($Skip -contains $Id) { [void]$results.Add([ordered]@{ id = $Id; ok = $null; skipped = $true }); Write-Host "skip  $Id"; return }
    try {
        $detail = & $Body
        [void]$results.Add([ordered]@{ id = $Id; ok = $true; detail = "$detail" }); Write-Host "ok    $Id $detail"
    } catch {
        [void]$results.Add([ordered]@{ id = $Id; ok = $false; error = "$_" }); Write-Host "FAIL  ${Id}: $_"
    }
}
function Expect($Got, $Want, [string]$What) {
    if ("$Got" -ne "$Want") { throw "${What}: got '$Got', want '$Want'" }
}
function RegGet([string]$Path, [string]$Name, [switch]$Raw) {
    $k = Get-Item -Path $Path
    if ($Raw) { return $k.GetValue($(if ($Name -eq '(default)') { '' } else { $Name }), $null, 'DoNotExpandEnvironmentNames') }
    return $k.GetValue($(if ($Name -eq '(default)') { '' } else { $Name }))
}
function WaitFor([scriptblock]$Cond, [int]$Seconds = 30) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) { if (& $Cond) { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}

Write-Host ("x2x corpus test: {0}-bit process on {1}-bit Windows, expecting {2}" -f
    ([IntPtr]::Size * 8), $(if ([Environment]::Is64BitOperatingSystem) { 64 } else { 32 }), $S.Dir)

Check 'files' {
    foreach ($f in $S.Exe, $S.Dll, $S.SharedDll, $S.Sys32Exe, (Join-Path $S.Data 'config.ini')) {
        if (-not (Test-Path -LiteralPath $f)) { throw "missing $f" }
    }
    $out = & $S.Exe
    if ($LASTEXITCODE -ne 0 -or "$out" -notmatch 'x2xcorpus32 ok') { throw "exe: $out" }
    $out
}
Check 'short-path' {
    $v = RegGet $S.VendorKey 'ShortExe'
    if (-not (Test-Path -LiteralPath $v)) { throw "8.3 path in the registry doesn't resolve: $v" }
    Expect $v (Join-Path $S.ShortDir 'x2xcorpus32.exe') 'ShortExe'
    $v
}
Check 'com' {
    $t = [Type]::GetTypeFromProgID($S.ProgId, $true)
    $o = [Activator]::CreateInstance($t)
    if ($null -eq $o) { throw 'CreateInstance returned null' }
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($o)
    $p = RegGet ("HKLM:\SOFTWARE\Classes\CLSID\$($S.Clsid)\InprocServer32") '(default)'
    Expect $p $S.Dll 'InprocServer32'
}
Check 'vendor-key' {
    Expect (RegGet $S.VendorKey 'InstallDir') ($S.Dir + '\') 'InstallDir'
    Expect (RegGet $S.VendorKey 'DataDir' -Raw) '%ProgramData%\x2x Corpus' 'DataDir'
    $pl = RegGet $S.VendorKey 'Plugins'
    Expect $pl[0] (Join-Path $S.Dir 'plugins\a.dll') 'Plugins[0]'
    Expect (RegGet $S.VendorKey 'Version') 0x01020304 'Version'
}
Check 'uninstall' {
    Expect (RegGet $S.UninstKey 'UninstallString') $S.UninstallString 'UninstallString'
    Expect (RegGet $S.UninstKey 'InstallLocation') ($S.Dir + '\') 'InstallLocation'
    Expect (RegGet $S.UninstKey 'DisplayIcon') ($S.Exe + ',0') 'DisplayIcon'
}
Check 'app-paths' {
    Expect (RegGet $S.AppPathKey '(default)') $S.Exe 'App Paths'
    Expect (RegGet $S.AppPathKey 'Path') $S.Dir 'App Paths Path'
}
Check 'run' { Expect (RegGet $S.RunKey 'X2XCorpus') $S.RunValue 'Run' }
Check 'file-assoc' {
    Expect (RegGet 'HKLM:\SOFTWARE\Classes\.x2xc' '(default)') 'X2XCorpus.Document' '.x2xc'
    Expect (RegGet 'HKLM:\SOFTWARE\Classes\X2XCorpus.Document\shell\open\command' '(default)') $S.OpenCommand 'open command'
}
Check 'environment' {
    $envKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    Expect (RegGet $envKey 'X2X_CORPUS_HOME') $S.Dir 'X2X_CORPUS_HOME'
    $k = Get-Item $envKey
    if ($k.GetValueKind('Path') -ne 'ExpandString') { throw "PATH is $($k.GetValueKind('Path')), not REG_EXPAND_SZ" }
    if ((RegGet $envKey 'Path' -Raw) -split ';' -notcontains $S.Dir) { throw 'PATH lacks the corpus dir' }
}
Check 'service' {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$($S.Service)'"
    if (-not $svc) { throw 'service missing' }
    Expect $svc.PathName $S.ServiceCmd 'ImagePath'
    Start-Service $S.Service
    (Get-Service $S.Service).WaitForStatus('Running', '00:00:20')
    Stop-Service $S.Service
    (Get-Service $S.Service).WaitForStatus('Stopped', '00:00:20')
    'started and stopped'
}
Check 'task' {
    $t = Get-ScheduledTask -TaskPath $S.TaskPath -TaskName $S.TaskName
    Expect $t.Actions[0].Execute $S.Exe 'task Execute'
    $log = Join-Path $S.Data 'task.log'
    $before = if (Test-Path $log) { @(Get-Content $log).Count } else { 0 }
    Start-ScheduledTask -TaskPath $S.TaskPath -TaskName $S.TaskName
    if (-not (WaitFor { (Test-Path $log) -and @(Get-Content $log).Count -gt $before })) { throw 'task ran no line into task.log' }
    'ran'
}
Check 'odbc' {
    $d = Get-OdbcDsn -Name $S.Dsn -DsnType System -Platform '32-bit'
    Expect $d.DriverName 'SQL Server' 'DSN driver'
}
Check 'firewall' {
    $f = Get-NetFirewallRule -DisplayName $S.FwRule | Get-NetFirewallApplicationFilter
    Expect $f.Program $S.Exe 'firewall program'
}
Check 'shortcuts' {
    $sh = New-Object -ComObject WScript.Shell
    foreach ($l in $S.LnkDesktop, $S.LnkStart) {
        $k = $sh.CreateShortcut($l)
        Expect $k.TargetPath $S.Exe "$l target"
        Expect $k.WorkingDirectory $S.Dir "$l working dir"
    }
}
Check 'printer' { if (-not (Get-Printer -Name $S.Printer)) { throw 'printer missing' } }
Check 'user' {
    Expect (RegGet $S.UserKey 'LastFile') (Join-Path $S.Dir 'sample.x2xc') 'HKCU LastFile'
    Expect (RegGet 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'X2XCorpusUser') $S.RunValue 'HKCU Run'
}

$failed = @($results | Where-Object { $_.ok -eq $false }).Count
$doc = [ordered]@{
    schema = 'x2x.corpus-test'; version = 1
    computer = $env:COMPUTERNAME
    os_bits = $(if ([Environment]::Is64BitOperatingSystem) { 64 } else { 32 })
    process_bits = [IntPtr]::Size * 8
    install_dir = $S.Dir; checks = $results; failed = $failed
}
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
$doc | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 -Path $OutFile
Write-Host "wrote $OutFile; $failed failed check(s)"
exit $failed
