<#
.SYNOPSIS
  x2x fixture collector. Gathers hives, a full file manifest and a live
  inventory from a TEST VM, and packs them into <=95 MB parts for committing.

.DESCRIPTION
  RUN ONLY ON TEST VMs WITH THROWAWAY ACCOUNTS AND PASSWORDS. The output
  contains the SAM and SECURITY hives (password hashes, LSA secrets).

  Works on Windows 10 x86 and x64 (Windows PowerShell 5.1, nothing to install).
  On x64 it re-launches itself in 64-bit PowerShell if started from 32-bit.

  Output: <OutRoot>\<Label>.zip (or .zip.001, .zip.002 ... if larger than
  -PartSizeMB) plus <Label>.sha256. Contents of the zip:
    meta.json                  collector version, label, timings, errors
    hives\raw\...              raw hive files + .LOG1/.LOG2 from a VSS snapshot
    hives\saved\...            'reg save' copies (compact, clean)
    hives\bcd.hiv              'bcdedit /export'
    manifest.jsonl.gz          one JSON object per file/dir on the system volume
    inventory\*.json, *.txt    live-API ground truth (OS, CPU, disks, apps,
                               services, drivers, tasks, printers, network ...)
    tasks\...                  exported scheduled-task XML

.PARAMETER Label
  Lower-case id, e.g. golden-x86-19045-pro-clean, oracle-x64-19045-pro-corpus.

.PARAMETER Roots
  Limit the manifest to these folders (default: whole system drive). Used by CI.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File D:\Collect-X2XFixture.ps1 -Label golden-x86-19045-pro-clean -IAcknowledgeThisIsATestVM
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9][a-z0-9.-]{2,80}$')][string]$Label,
    [string]$OutRoot = "$env:SystemDrive\x2x-fixtures",
    [switch]$IAcknowledgeThisIsATestVM,
    [switch]$NoHashes,
    [switch]$NoManifest,
    [switch]$NoVss,
    [string[]]$Roots,
    [int]$PartSizeMB = 95
)

$ErrorActionPreference = 'Stop'
$CollectorVersion = '1.0.0'

if (-not $IAcknowledgeThisIsATestVM) {
    throw "Refusing to run: pass -IAcknowledgeThisIsATestVM. This collects SAM/SECURITY hives; use only on test VMs with throwaway accounts."
}

# --- 64-bit relaunch -------------------------------------------------------
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    Write-Host "Re-launching in 64-bit PowerShell: $ps64"
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath) + ($MyInvocation.BoundParameters.GetEnumerator() | ForEach-Object {
        if ($_.Value -is [switch]) { if ($_.Value) { "-$($_.Key)" } }
        elseif ($_.Value -is [array]) { "-$($_.Key)"; ($_.Value -join ',') }
        else { "-$($_.Key)"; "$($_.Value)" }
    })
    & $ps64 @argList
    exit $LASTEXITCODE
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run from an elevated PowerShell (Administrator)."
}

$started = Get-Date
$work = Join-Path $OutRoot $Label
if (Test-Path $work) { throw "$work already exists; pick a new label or delete it." }
New-Item -ItemType Directory -Force -Path $work, "$work\hives\raw", "$work\hives\saved", "$work\inventory", "$work\tasks" | Out-Null
$errors = New-Object System.Collections.ArrayList
$log = Join-Path $work 'collector.log'

function Log([string]$msg) {
    $line = '{0:yyyy-MM-ddTHH:mm:ss} {1}' -f (Get-Date), $msg
    Write-Host $line
    Add-Content -Path $log -Value $line -Encoding UTF8
}
function Try-Step([string]$name, [scriptblock]$block) {
    Log "step: $name"
    try { & $block }
    catch {
        $m = "$name failed: $($_.Exception.Message)"
        Log "  ERROR $m"
        [void]$errors.Add($m)
    }
}
function Save-Json($obj, [string]$path, [int]$depth = 6) {
    $obj | ConvertTo-Json -Depth $depth | Out-File -FilePath $path -Encoding UTF8
}
function Get-RegValues([string]$path) {
    $h = [ordered]@{}
    $k = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if ($null -eq $k) { return $null }
    foreach ($n in $k.GetValueNames()) {
        $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
        if ($v -is [byte[]]) { $v = [BitConverter]::ToString($v) }
        $h[$n] = $v
    }
    return $h
}

Log "x2x collector $CollectorVersion label=$Label on $env:COMPUTERNAME"

# --- facts -------------------------------------------------------------
Try-Step 'os' {
    $cv = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if ($cv.Contains('DigitalProductId')) { $cv['DigitalProductId'] = '(present)' }
    if ($cv.Contains('DigitalProductId4')) { $cv['DigitalProductId4'] = '(present)' }
    $os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, OperatingSystemSKU, ProductType, Locale, OSLanguage, InstallDate, LastBootUpTime, SystemDrive, WindowsDirectory
    $cs = Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain, Manufacturer, Model, SystemType, TotalPhysicalMemory
    Save-Json ([ordered]@{
            CurrentVersion = $cv
            Win32_OperatingSystem = $os
            Win32_ComputerSystem = $cs
            firmware_type = $env:firmware_type
            PROCESSOR_ARCHITECTURE = $env:PROCESSOR_ARCHITECTURE
            MachineGuid = (Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
            ComputerName = (Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName')
            TimeZone = (Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation')
            Select = (Get-RegValues 'HKLM:\SYSTEM\Select')
            PowerHiberbootEnabled = (Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power')
        }) "$work\inventory\os.json"
}
Try-Step 'cpu' {
    Get-CimInstance Win32_Processor | Select-Object Name, Manufacturer, Caption, Family, Architecture, AddressWidth, DataWidth, ProcessorId, NumberOfCores, NumberOfLogicalProcessors, VirtualizationFirmwareEnabled, SecondLevelAddressTranslationExtensions |
        ConvertTo-Json -Depth 3 | Out-File "$work\inventory\cpu.json" -Encoding UTF8
    $cp = Get-RegValues 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0'
    Save-Json $cp "$work\inventory\cpu-registry.json"
    # IsProcessorFeaturePresent for every PF_ index the OS knows about
    Add-Type -Namespace X2X -Name K32 -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool IsProcessorFeaturePresent(uint f);'
    $pf = [ordered]@{}
    0..63 | ForEach-Object { $pf["PF_$_"] = [X2X.K32]::IsProcessorFeaturePresent([uint32]$_) }
    Save-Json $pf "$work\inventory\cpu-pf.json"
}
Try-Step 'disks' {
    Get-Disk | Select-Object Number, FriendlyName, BusType, PartitionStyle, Size, IsBoot, IsSystem, OperationalStatus | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\disks.json" -Encoding UTF8
    Get-Partition | Select-Object DiskNumber, PartitionNumber, DriveLetter, Offset, Size, Type, MbrType, GptType, IsActive, IsBoot, IsSystem, IsHidden, AccessPaths | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\partitions.json" -Encoding UTF8
    Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, DriveType, HealthStatus, Size, SizeRemaining, ObjectId | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\volumes.json" -Encoding UTF8
    & manage-bde.exe -status 2>&1 | Out-File "$work\inventory\manage-bde.txt" -Encoding UTF8
    & fsutil.exe dirty query $env:SystemDrive 2>&1 | Out-File "$work\inventory\fsutil-dirty.txt" -Encoding UTF8
    & fsutil.exe 8dot3name query $env:SystemDrive 2>&1 | Out-File "$work\inventory\fsutil-8dot3.txt" -Encoding UTF8
    & fsutil.exe fsinfo ntfsinfo $env:SystemDrive 2>&1 | Out-File "$work\inventory\fsutil-ntfsinfo.txt" -Encoding UTF8
}
Try-Step 'boot' {
    & bcdedit.exe /enum all /v 2>&1 | Out-File "$work\inventory\bcdedit-enum-all.txt" -Encoding UTF8
    & bcdedit.exe /export "$work\hives\bcd.hiv" 2>&1 | Out-File "$work\inventory\bcdedit-export.txt" -Encoding UTF8
    & reagentc.exe /info 2>&1 | Out-File "$work\inventory\reagentc-info.txt" -Encoding UTF8
    $ra = Join-Path $env:windir 'System32\Recovery\ReAgent.xml'
    if (Test-Path $ra) { Copy-Item $ra "$work\inventory\ReAgent.xml" }
}
Try-Step 'activation' {
    Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" |
        Select-Object Name, Description, ApplicationID, ProductKeyChannel, LicenseStatus, PartialProductKey, LicenseFamily, GracePeriodRemaining |
        ConvertTo-Json -Depth 3 | Out-File "$work\inventory\activation.json" -Encoding UTF8
    & cscript.exe //nologo "$env:windir\System32\slmgr.vbs" /dlv 2>&1 | Out-File "$work\inventory\slmgr-dlv.txt" -Encoding UTF8
}
Try-Step 'pnp' {
    Get-CimInstance Win32_PnPEntity | Select-Object Name, PNPClass, PNPDeviceID, HardwareID, CompatibleID, Service, ClassGuid, Status, ConfigManagerErrorCode |
        ConvertTo-Json -Depth 3 | Out-File "$work\inventory\pnp.json" -Encoding UTF8
    & pnputil.exe /enum-drivers 2>&1 | Out-File "$work\inventory\pnputil-enum-drivers.txt" -Encoding UTF8
    Get-CimInstance Win32_SystemDriver | Select-Object Name, DisplayName, PathName, ServiceType, StartMode, State, ErrorControl |
        ConvertTo-Json -Depth 3 | Out-File "$work\inventory\drivers.json" -Encoding UTF8
}
Try-Step 'services' {
    Get-CimInstance Win32_Service | Select-Object Name, DisplayName, PathName, ServiceType, StartMode, State, StartName, ProcessId |
        ConvertTo-Json -Depth 3 | Out-File "$work\inventory\services.json" -Encoding UTF8
}
Try-Step 'apps' {
    $apps = New-Object System.Collections.ArrayList
    $views = if ([Environment]::Is64BitOperatingSystem) { @('Registry64', 'Registry32') } else { @('Default') }
    foreach ($view in $views) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Enum]::Parse([Microsoft.Win32.RegistryView], $view))
        $k = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
        if ($null -eq $k) { continue }
        foreach ($sub in $k.GetSubKeyNames()) {
            $sk = $k.OpenSubKey($sub)
            $h = [ordered]@{ view = "HKLM-$view"; key = $sub }
            foreach ($n in $sk.GetValueNames()) {
                $v = $sk.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
                if ($v -is [byte[]]) { $v = [BitConverter]::ToString($v) }
                $h[$n] = $v
            }
            [void]$apps.Add($h)
        }
    }
    foreach ($u in (Get-ChildItem 'Registry::HKEY_USERS')) {
        $sid = $u.PSChildName
        $p = "Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        if (Test-Path $p) {
            foreach ($e in (Get-ChildItem $p)) {
                $h = [ordered]@{ view = "HKU-$sid"; key = $e.PSChildName }
                $vals = Get-RegValues $e.PSPath
                if ($null -ne $vals) { foreach ($kv in $vals.GetEnumerator()) { $h[$kv.Key] = $kv.Value } }
                [void]$apps.Add($h)
            }
        }
    }
    Save-Json $apps "$work\inventory\uninstall.json" 4
    # MSI products (all contexts) with install location and cached package path.
    # WindowsInstaller.Installer has no usable type info in PowerShell: use InvokeMember.
    function ComGet($o, [string]$name, [object[]]$a = @()) { $o.GetType().InvokeMember($name, [Reflection.BindingFlags]::GetProperty, $null, $o, $a) }
    $msi = New-Object System.Collections.ArrayList
    $inst = New-Object -ComObject WindowsInstaller.Installer
    # PowerShell unrolls the returned COM collection into an array of Product objects
    # (so 'Count'/'Item' on it fail); iterate the unrolled array instead.
    $prods = @(ComGet $inst 'ProductsEx' @('', 's-1-1-0', 7))
    foreach ($p in $prods) {
        if ($null -eq $p) { continue }
        $h = [ordered]@{ ProductCode = (ComGet $p 'ProductCode'); Context = (ComGet $p 'Context'); UserSid = (ComGet $p 'UserSid') }
        foreach ($prop in 'ProductName', 'VersionString', 'Publisher', 'InstallLocation', 'LocalPackage', 'InstallSource', 'PackageName', 'AssignmentType') {
            try { $h[$prop] = ComGet $p 'InstallProperty' @($prop) } catch { $h[$prop] = $null }
        }
        [void]$msi.Add($h)
    }
    Save-Json $msi "$work\inventory\msi-products.json" 4
    try { Get-AppxPackage -AllUsers | Select-Object Name, PackageFullName, Architecture, Version, SignatureKind, IsFramework, InstallLocation | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\appx.json" -Encoding UTF8 } catch { }
    try { Get-AppxProvisionedPackage -Online | Select-Object DisplayName, PackageName, Version, Architecture | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\appx-provisioned.json" -Encoding UTF8 } catch { }
}
Try-Step 'tasks' {
    $all = New-Object System.Collections.ArrayList
    Get-ScheduledTask | ForEach-Object {
        $t = $_
        $actions = @($t.Actions | ForEach-Object { [ordered]@{ Execute = $_.Execute; Arguments = $_.Arguments; WorkingDirectory = $_.WorkingDirectory; ClassId = $_.ClassId } })
        [void]$all.Add([ordered]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; Author = $t.Author; State = "$($t.State)"; UserId = $t.Principal.UserId; LogonType = "$($t.Principal.LogonType)"; RunLevel = "$($t.Principal.RunLevel)"; Actions = $actions })
        if ($t.TaskPath -notlike '\Microsoft\*') {
            $safe = (($t.TaskPath + $t.TaskName) -replace '[\\/:*?"<>|]', '_').Trim('_')
            Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Out-File "$work\tasks\$safe.xml" -Encoding Unicode
        }
    }
    Save-Json $all "$work\inventory\tasks.json" 5
}
Try-Step 'printers' {
    Get-Printer | Select-Object Name, DriverName, PortName, Shared, ShareName, Type, Location, Comment, PrintProcessor, Datatype | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\printers.json" -Encoding UTF8
    Get-PrinterDriver | Select-Object Name, Manufacturer, PrinterEnvironment, MajorVersion, DriverVersion, InfPath, ConfigFile, DataFile | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\printer-drivers.json" -Encoding UTF8
    Get-PrinterPort | Select-Object Name, Description, PortMonitor, PrinterHostAddress, PortNumber | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\printer-ports.json" -Encoding UTF8
}
Try-Step 'network' {
    Get-NetAdapter -IncludeHidden | Select-Object Name, InterfaceDescription, InterfaceGuid, MacAddress, ifIndex, Status, PnPDeviceID, DriverFileName | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\net-adapters.json" -Encoding UTF8
    Get-NetIPAddress | Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, IPAddress, PrefixLength, PrefixOrigin, SuffixOrigin | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\net-ip.json" -Encoding UTF8
    Get-NetRoute | Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, Protocol, Store | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\net-routes.json" -Encoding UTF8
    Get-DnsClientServerAddress | Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, ServerAddresses | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\net-dns.json" -Encoding UTF8
    & netsh.exe advfirewall firewall show rule name=all verbose 2>&1 | Out-File "$work\inventory\firewall-rules.txt" -Encoding UTF8
    & netsh.exe winsock show catalog 2>&1 | Out-File "$work\inventory\winsock-catalog.txt" -Encoding UTF8
}
Try-Step 'odbc' {
    Get-OdbcDsn | Select-Object Name, DsnType, Platform, DriverName, Attribute | ConvertTo-Json -Depth 4 | Out-File "$work\inventory\odbc-dsn.json" -Encoding UTF8
    Get-OdbcDriver | Select-Object Name, Platform, Attribute | ConvertTo-Json -Depth 4 | Out-File "$work\inventory\odbc-drivers.json" -Encoding UTF8
}
Try-Step 'misc' {
    Save-Json ([ordered]@{
            Machine = (Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
            User = (Get-RegValues 'HKCU:\Environment')
        }) "$work\inventory\environment.json"
    Save-Json ([ordered]@{
            HKLM_Run = (Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
            HKLM_Wow_Run = (Get-RegValues 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
            HKLM_RunOnce = (Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')
            HKCU_Run = (Get-RegValues 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
        }) "$work\inventory\run-keys.json"
    Save-Json ([ordered]@{
            HKLM_Fonts = (Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts')
            HKCU_Fonts = (Get-RegValues 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts')
        }) "$work\inventory\fonts.json"
    Get-HotFix | Select-Object HotFixID, Description, InstalledOn | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\hotfixes.json" -Encoding UTF8
    try { Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | Select-Object FeatureName | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\features.json" -Encoding UTF8 } catch { }
    Get-LocalUser | Select-Object Name, SID, Enabled, PrincipalSource | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\local-users.json" -Encoding UTF8
    Get-CimInstance Win32_UserProfile | Select-Object SID, LocalPath, Special, Loaded | ConvertTo-Json -Depth 3 | Out-File "$work\inventory\profiles.json" -Encoding UTF8
    & powercfg.exe /a 2>&1 | Out-File "$work\inventory\powercfg-a.txt" -Encoding UTF8
}

# --- hives -------------------------------------------------------------
$profiles = @(Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath })
$defaultProfile = (Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').Default

Try-Step 'reg-save' {
    foreach ($h in 'SYSTEM', 'SOFTWARE', 'SAM', 'SECURITY') {
        & reg.exe save "HKLM\$h" "$work\hives\saved\$h" /y 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg save HKLM\$h failed ($LASTEXITCODE)" }
    }
    & reg.exe save 'HKU\.DEFAULT' "$work\hives\saved\DEFAULT" /y 2>&1 | Out-Null
    Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+(_Classes)?$' } | ForEach-Object {
        & reg.exe save "HKU\$($_.PSChildName)" "$work\hives\saved\HKU_$($_.PSChildName)" /y 2>&1 | Out-Null
    }
}

if (-not $NoVss) {
    Try-Step 'vss-raw-hives' {
        $sc = (Get-WmiObject -List Win32_ShadowCopy).Create("$env:SystemDrive\", 'ClientAccessible')
        if ($sc.ReturnValue -ne 0) { throw "Win32_ShadowCopy.Create returned $($sc.ReturnValue)" }
        $shadow = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $sc.ShadowID }
        $link = "$env:SystemDrive\x2x-shadow-$PID"
        & cmd.exe /c mklink /d "$link" "$($shadow.DeviceObject)\" | Out-Null
        try {
            $cfg = "$link\Windows\System32\config"
            Get-ChildItem -LiteralPath $cfg -Force | Where-Object { -not $_.PSIsContainer -and $_.Name -match '^(SYSTEM|SOFTWARE|SAM|SECURITY|DEFAULT|DRIVERS|ELAM|BBI)(\.LOG1|\.LOG2)?$' } |
                ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination "$work\hives\raw\config_$($_.Name)" -Force }
            $plist = @($profiles | ForEach-Object { @{ sid = $_.SID; path = $_.LocalPath } })
            if ($defaultProfile) { $plist += @{ sid = 'Default'; path = [Environment]::ExpandEnvironmentVariables($defaultProfile) } }
            foreach ($p in $plist) {
                $rel = $p.path.Substring(2) # strip "C:"
                $dst = "$work\hives\raw\profile_$($p.sid)"
                New-Item -ItemType Directory -Force -Path $dst | Out-Null
                foreach ($f in 'NTUSER.DAT', 'NTUSER.DAT.LOG1', 'NTUSER.DAT.LOG2', 'AppData\Local\Microsoft\Windows\UsrClass.dat', 'AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1', 'AppData\Local\Microsoft\Windows\UsrClass.dat.LOG2') {
                    $src = "$link$rel\$f"
                    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $dst (Split-Path $f -Leaf)) -Force }
                }
            }
        }
        finally {
            & cmd.exe /c rmdir "$link" | Out-Null
            $shadow.Delete()
        }
    }
}

# --- manifest ----------------------------------------------------------
if (-not $NoManifest) {
    Try-Step 'manifest' {
        Add-Type -TypeDefinition (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'X2XWalker.cs'))
        $backup = [X2X.Priv]::Enable('SeBackupPrivilege')
        Log "  SeBackupPrivilege enabled: $backup"
        $drive = $env:SystemDrive + '\'
        $outRel = $OutRoot.Substring(2).TrimEnd('\').ToLowerInvariant()
        $targets = if ($Roots) { $Roots } else { @($drive) }
        $i = 0
        foreach ($t in $targets) {
            $w = New-Object X2X.Walker
            $w.Root = $t
            foreach ($s in '\system volume information', '\$recycle.bin', '\pagefile.sys', '\hiberfil.sys', '\swapfile.sys', $outRel) { $w.SkipPrefixes.Add($s) }
            $w.NoHashPrefixes.Add('\windows\winsxs')
            $w.NoHashPrefixes.Add('\windows\servicing\lcu')
            $w.NoHashPrefixes.Add('\windows\softwaredistribution')
            $w.Hashes = -not $NoHashes
            $w.ProgressFile = "$work\manifest.progress"
            $name = if ($i -eq 0) { 'manifest.jsonl.gz' } else { "manifest.$i.jsonl.gz" }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $w.Run("$work\$name")
            Log ("  {0}: {1} entries ({2} files, {3} dirs), {4} errors, {5} MiB hashed, {6}" -f $t, $w.Entries, $w.Files, $w.Dirs, $w.Errors, ($w.HashedBytes -shr 20), $sw.Elapsed)
            $i++
        }
        Remove-Item "$work\manifest.progress" -ErrorAction SilentlyContinue
    }
}

# --- pack --------------------------------------------------------------
$meta = [ordered]@{
    collector_version = $CollectorVersion
    label             = $Label
    computer          = $env:COMPUTERNAME
    started_utc       = $started.ToUniversalTime().ToString('o')
    finished_utc      = (Get-Date).ToUniversalTime().ToString('o')
    is64bit_os        = [Environment]::Is64BitOperatingSystem
    errors            = @($errors)
}
Save-Json $meta "$work\meta.json"

Log 'packing'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $OutRoot "$Label.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($work, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
$parts = @()
$partBytes = [int64]$PartSizeMB * 1MB
if ((Get-Item $zip).Length -gt $partBytes) {
    $in = [IO.File]::OpenRead($zip)
    try {
        $buf = New-Object byte[] (4MB)
        $n = 1
        while ($in.Position -lt $in.Length) {
            $pname = '{0}.{1:000}' -f $zip, $n
            $out = [IO.File]::Create($pname)
            try {
                $written = 0
                while ($written -lt $partBytes) {
                    $want = [int][Math]::Min($buf.Length, $partBytes - $written)
                    $r = $in.Read($buf, 0, $want)
                    if ($r -le 0) { break }
                    $out.Write($buf, 0, $r); $written += $r
                }
            }
            finally { $out.Close() }
            $parts += $pname; $n++
        }
    }
    finally { $in.Close() }
    Remove-Item $zip
}
else { $parts = @($zip) }
$sums = $parts | ForEach-Object { '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 $_).Hash.ToLowerInvariant(), (Split-Path $_ -Leaf) }
$sums | Out-File (Join-Path $OutRoot "$Label.sha256") -Encoding ASCII
Log ("done in {0}; {1} error(s); output:" -f ((Get-Date) - $started), $errors.Count)
$parts | ForEach-Object { Log ("  {0} ({1:N1} MB)" -f $_, ((Get-Item $_).Length / 1MB)) }
if ($errors.Count) { $errors | ForEach-Object { Log "  error: $_" } }
