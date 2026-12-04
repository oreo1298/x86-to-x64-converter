# Shared by Install-X2XCorpus.ps1 and Test-X2XCorpus.ps1: every name and expected value of
# the corpus, computed from the *current* 32-bit environment, so the same expectations hold
# on the golden x86 VM, the x64 oracle (native install) and a converted machine.

function Get-X2XCorpusSpec {
    $name = 'x2x Corpus'
    $dir = Join-Path ${env:ProgramFiles} $name                 # 32-bit process: "Program Files (x86)" on x64
    $common = Join-Path ${env:CommonProgramFiles} $name
    $data = Join-Path $env:ProgramData $name
    $exe = Join-Path $dir 'x2xcorpus32.exe'
    $short = $dir
    try { $short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($dir).ShortPath } catch { }
    [ordered]@{
        Name        = $name
        Dir         = $dir
        ShortDir    = $short
        Common      = $common
        Data        = $data
        Exe         = $exe
        Dll         = Join-Path $dir 'x2xcorpus32.dll'
        SharedDll   = Join-Path $common 'shared.dll'
        Sys32Exe    = Join-Path $env:windir 'System32\x2xcorpus32.exe'   # redirected to SysWOW64 on x64
        VendorKey   = 'HKLM:\SOFTWARE\x2x Corpus'
        UninstKey   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X2XCorpus'
        AppPathKey  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\x2xcorpus32.exe'
        RunKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        UserKey     = 'HKCU:\Software\x2x Corpus'
        ProgId      = 'X2XCorpus.Object.1'
        Clsid       = '{A1C0E000-0000-4000-8000-00000000C001}'
        Service     = 'X2XCorpusSvc'
        TaskPath    = '\x2x Corpus\'
        TaskName    = 'Daily'
        Dsn         = 'x2x Corpus SQL'
        FwRule      = 'x2x Corpus'
        Printer     = 'x2x Corpus Printer'
        LnkDesktop  = Join-Path $env:PUBLIC 'Desktop\x2x Corpus.lnk'
        LnkStart    = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\x2x Corpus\x2x Corpus.lnk'
        # expected registry/command strings (what an installer writes; x2x must make them hold after conversion)
        RunValue    = ('"{0}" --log "{1}"' -f $exe, (Join-Path $data 'run.log'))
        OpenCommand = ('"{0}" "%1"' -f $exe)
        UninstallString = ('"{0}" --uninstall' -f $exe)
        ServiceCmd  = ('"{0}" --service' -f $exe)
        TaskArgs    = ('--log "{0}"' -f (Join-Path $data 'task.log'))
    }
}

function Test-X2XIsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-X2XAs32Bit {
    # Re-run the calling script in 32-bit Windows PowerShell when on a 64-bit process.
    # Returns $true if it relaunched (the caller should exit with $LASTEXITCODE).
    param([string]$ScriptPath, [string[]]$Arguments)
    if (-not [Environment]::Is64BitProcess) { return $false }
    $ps32 = Join-Path $env:windir 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
    # Out-Host: otherwise the child's output becomes this function's return value and is lost
    & $ps32 -NoProfile -ExecutionPolicy Bypass -File $ScriptPath @Arguments | Out-Host
    return $true
}
