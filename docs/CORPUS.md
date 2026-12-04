# Test corpus

The corpus is a set of 32-bit software installed the same way on the golden x86
VM and the x64 oracle VM ([PROXMOX.md](PROXMOX.md)). It serves three purposes:

1. **Ground truth for the WOW64 layout.** On the oracle, a 32-bit installer
   writes where Windows x64 puts 32-bit software. Diffing `clean → corpus` on
   the oracle against our conversion of `clean → corpus` from the golden VM shows
   whether `x2x/hive/wow64map.py`, the ownership rules and the path rewriter
   reproduce a native install (TR-002).
2. **Fixtures for M2/M3** (the `corpus` fixture zips from the collector).
3. **Functional verification after a conversion** (`Test-X2XCorpus.ps1` must
   pass on the converted VM exactly as it does on both reference VMs; TR-003).

## What's in it

`tools/corpus/Install-X2XCorpus.ps1` always runs as a **32-bit process** (on x64
it relaunches itself under `SysWOW64\WindowsPowerShell`), so every write lands
where a 32-bit installer's would.

| Mechanism | Corpus item | What the conversion must get right |
|---|---|---|
| Program Files | `%ProgramFiles%\x2x Corpus\x2xcorpus32.exe`, `.dll` (folder name with a space, so it has an 8.3 name) | relocation to `Program Files (x86)` |
| Common Files | `%CommonProgramFiles%\x2x Corpus\shared.dll` | relocation |
| System32 | `%windir%\System32\x2xcorpus32.exe` | relocation to `SysWOW64` |
| ProgramData | `%ProgramData%\x2x Corpus\config.ini` with absolute paths in it | text rewrite |
| COM | `x2xcorpus32.dll`, a real in-proc server registered by `regsvr32` through its own `DllRegisterServer` (CLSID `{A1C0E000-0000-4000-8000-00000000C001}`, ProgID `X2XCorpus.Object.1`) | CLSID → `Classes\WOW6432Node`, ProgID shared, path rewritten; object creatable from a 32-bit process |
| Vendor key | `HKLM\SOFTWARE\x2x Corpus`: REG_SZ, REG_EXPAND_SZ (`%ProgramData%`), REG_MULTI_SZ (absolute + `%CommonProgramFiles%`), an 8.3 path, REG_BINARY that mentions a path, REG_DWORD | `WOW6432Node`, rewritten values, 8.3 re-shortened, binary untouched |
| Uninstall | `...\Uninstall\X2XCorpus` | `WOW6432Node`, strings rewritten |
| App Paths | `...\App Paths\x2xcorpus32.exe` | shared key, values rewritten |
| Run | machine Run (quoted exe + quoted argument) and user Run | machine → `WOW6432Node\...\Run`; user Run stays |
| File association | `.x2xc` → `X2XCorpus.Document`, `shell\open\command`, `DefaultIcon` | shared Classes, command rewritten |
| Environment | machine `X2X_CORPUS_HOME`, PATH entry (PATH must stay REG_EXPAND_SZ), user `X2X_CORPUS_USER` | SYSTEM + NTUSER values rewritten |
| Service | `X2XCorpusSvc`, a real 32-bit own-process service, manual start | ImagePath rewritten; starts and stops |
| Scheduled task | `\x2x Corpus\Daily`, runs as SYSTEM, writes a log line | re-registered with the rewritten path; runs |
| ODBC | 32-bit system DSN `x2x Corpus SQL` (inbox `SQL Server` driver) | 32-bit ODBC view (`WOW6432Node\ODBC`) |
| Firewall | inbound rule for the exe | program path rewritten |
| Shortcuts | Public Desktop + Start Menu `.lnk` | target, working dir, icon rewritten |
| Printer | queue `x2x Corpus Printer` on the inbox *Microsoft Print To PDF* driver | queue recreated at first boot |
| User hive | `HKCU\Software\x2x Corpus` values | NTUSER rewrite |

`-RealApps` adds 7-Zip (MSI), Notepad++, VLC, PuTTY (MSI) and the VC++
2015–2022 x86 redistributable from their vendors. Versions are pinned in the
script, hashes are recorded in the output rather than pinned (vendors replace
files). Install them on both VMs on the same day.

The binaries are built from `tools/corpus/src` by `tools/corpus/build-testbins.sh`
(mingw-w64, reproducible: same source → same bytes). They contain nothing but
what's described above.

## Running it

In each VM, from the `clean` snapshot, elevated PowerShell (tools are in
`C:\x2x-tools`; refresh them with `tools/proxmox/x2x-tools-iso.sh --vmid N`):

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Install-X2XCorpus.ps1 -IAcknowledgeThisIsATestVM -RealApps
```

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Test-X2XCorpus.ps1
```

Expected: `wrote C:\x2x-fixtures\corpus-install.json; 0 failed step(s)` and
`wrote C:\x2x-fixtures\corpus-test.json; 0 failed check(s)`. Then shut down,
`qm snapshot <vmid> corpus`, and collect with the `...-corpus` label (PROXMOX.md §6).

Windows CI runs the install and the test on every change to `tools/corpus`
(the runner is x64, so CI plays the oracle's role, minus the real apps).
