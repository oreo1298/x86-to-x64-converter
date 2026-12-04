# DESIGN.md: x2x, in-place x86 → x64 Windows 10 conversion

Status markers used below: **[verified]** = shown by a test in this repo or a
recorded experiment; **[TR-nnn]** = waiting on a Windows/VM/bare-metal run;
**[design]** = decided, not yet implemented.

## 1. What we're building

Lay down a clean x64 Windows 10 of the same edition and build, transplant the
x86 installation's state into it, and relocate 32-bit apps to where WOW64
expects them. Everything x64 Windows can run comes across; everything else is
reported with a reason (LIMITATIONS.md). Nothing is destroyed until
`finalize`; `rollback` restores the original exactly.

Prior art and what we take from it:

| Source | What we use |
|---|---|
| virt-v2v / libguestfs | The two-stage split (offline edit + first-boot service); "minimal registry changes" lesson: their half-registered `guestor` boot driver later broke `pnputil /enum-drivers`, so we never leave partial DriverDatabase entries; refuse hibernated/Fast-Startup disks like they do. |
| hivex | Independent cross-check of our hive files in tests. Not usable as the engine: no class-name read/write (LSA boot key), no log replay, not on WinPE (DECISIONS D-002). |
| wimlib | Image apply on both runtimes. NTFS-3G mode restores SDs, DOS names, ADS, reparse points, hard links, object IDs; only to a volume root; refuses existing paths (D-003, D-004). |
| MS docs: Registry Keys Affected by WOW64, Registry Redirector, File System Redirector | The redirection map (§6.1) and the System32 exemptions (§7.2). |
| USMT / KB 2481190 | x86→x64 USMT migrates settings, not apps; COM+ catalog corrupts when carried across architectures → we keep the x64 COM+ catalog and flag third-party COM+ apps. |
| Suhanov regf spec, SymCrypt | Hive format details, transaction-log recovery rules, Marvin32 [verified against SymCrypt KATs]. |

## 2. Architecture

```
x2x/
  core/        platform-neutral: facts model, compatibility rules, path rewriting,
               exe format detection, disk/partition parsing, journal
  hive/        regf reader/writer, log replay, overlays, WOW64 map, transforms
  assess/      fact collectors (offline: from a volume; live: from running x86 Windows)
               + classifier -> assessment JSON (schema v1) + report
  plan/        deterministic operation list from (assessment, source, target image)
  stage/       offline-stage executor (applies a plan via a backend, journals, undoes)
  backends/
    linux/     ntfs-3g mount, xattrs (DOS names, attrib, reparse), wimlib NTFS-3G apply
    windows/   WinPE: Win32 file APIs via ctypes (short names, backup semantics), wimlib.exe
  report/      text/HTML/JSON rendering
firstboot/     PowerShell first-boot stage (runs as SYSTEM in the new x64 Windows)
tools/         collector, Proxmox lab, WinPE media build, corpus
```

Rules: everything in `core`, `hive`, `plan`, `report` is pure Python with no
OS calls beyond reading/writing files handed to it. Backends implement a
small `VolumeFS` interface (§9). The plan is data, not code; the executor
is the only thing that writes to the target.

### Runtimes

| Runtime | assess | plan/dry-run | offline stage | first-boot | rollback |
|---|---|---|---|---|---|
| Live x86 Win10 (customer-facing check) | ✅ (live collector, x86 embeddable Python) | ✅ (read-only) | ❌ (OS in use) | n/a | ❌ |
| WinPE x64 (ADK) | ✅ (offline collector) | ✅ | ✅ | n/a | ✅ |
| Arch Linux live ISO / CachyOS + attached drive / raw image | ✅ | ✅ | ✅ [design, M5] | n/a | ✅ |
| New x64 Windows (SYSTEM) | n/a | n/a | n/a | ✅ | ✅ (schedules offline rollback) |

Linux feasibility evidence so far: ntfs-3g FUSE mounts work in this
container; wimlib NTFS-3G apply onto a populated volume works once
conflicts are moved aside; renames keep MFT records but drop DOS names (fixed
by explicit `system.ntfs_dos_name`) [verified 2026-12-04]. Nothing found yet that
needs Windows offline, so the Linux path is planned as a full peer of WinPE.

## 3. Pipeline and artifacts

`assess → plan → (dry-run) → convert (offline stage) → first-boot → verify → finalize | rollback`

| Step | Writes | Output |
|---|---|---|
| assess | nothing | `assessment.json` (schema `x2x.assessment/1`), `assessment.txt`/`.html` |
| plan | nothing | `plan.json` (schema `x2x.plan/1`): ordered ops, each with `id`, `phase`, `kind`, args, `undo`; built hives' SHA-256; `plan.sha256` (§3.1) |
| dry-run | nothing | `x2x plan --dry-run`: prints every op of the plan, grouped by phase (M3); the M4 executor's recording backend replays it with the executor's own checks |
| convert | target volume (only with `--execute --backup-verified ...`) | `\$X2X\state\journal.jsonl` (append + fsync per op), copies of plan/assessment (§3.2) |
| first-boot | new Windows | `\$X2X\state\firstboot\*.json`, logs, screenshots |
| verify | nothing | `verify.json` (automatic at end of first boot; re-runnable) |
| finalize | deletes `\$X2X\preserved` | — |
| rollback | target volume | replays journal undo records in reverse; then verifies source hashes |

### 3.2 The executor (M4, `x2x/stage/`; D-015)

`Executor(plan, sha256, vol, sysvol, hives=..., applier=...)`, `.run()` / `.rollback()`.
Volumes: `LocalVolume` (a mounted path: WinPE drive letter, ntfs-3g mount; create-only,
case-insensitive like NTFS) and `VirtualVolume` (in memory over listings, for the replay
`x2x plan` runs on every plan). Backends add 8.3 names (ntfs-3g xattr, SetFileShortNameW)
and the image applier (wimlib: directory mode in WinPE, NTFS-3G mode on an unmounted
device on Linux, D-003). Journal: `$X2X\state\journal.jsonl`; events are held in memory
until `$X2X\state` exists (ops 1–2), then written.

Per op: precondition → journal `begin` (with undo facts: the source's 8.3 name for a
rename) → act → verify (digests) → journal `done`. Resume: ops `done` are skipped; the
op in flight is undone, then redone. Rollback: every applied op's undo record, newest
first; stops at the first failure.

### On-disk layout during conversion (`C:` = the OS volume)

```
C:\$X2X\
  state\
    plan.json, assessment.json, journal.jsonl, journal.sealed (written last)
    boot-backup\      bootmgr, BCD (+ .LOG*), Boot\ (from the active partition), winre.x86.wim
    hives-built\      the hives we generated, before they're moved into place (for audit)
    firstboot\        first-boot payload (scripts, captured network config, printer list, ...)
  preserved\          the original top-level entries, moved here by rename:
    Windows\  Program Files\  ProgramData\  Users\ (minus profiles moved back)  PerfLogs\ ...
  image-set-aside\    the image's own copies of what the source's replace (§7.1), and the
                      image's config hives + State.ini, so nothing the image laid down is lost either
```

Why `\$X2X` not `Windows.old`: D-006.

### 3.1 The plan (M3, `x2x/plan/plan.py`)

`x2x plan --root D:\ --image E:\sources\install.wim [--index N] [--baseline F] [--out DIR] [--dry-run]`
reads the source volume, the image (listing via `wimlib-imagex dir --detailed`, plus its
SOFTWARE/SYSTEM extracted to a temp dir) and, optionally, an x86 baseline fixture of the
same build. It refuses if the assessment is blocked. Then, in order:

1. **Files** (`x2x/plan/files.py`, §7.1): which top-level entries move aside, which image
   entries are set aside, every carry (from `$X2X\preserved\…` to its x64 path, rename or
   copy), what stays in `preserved`, and conflicts. The carries give the relocation table.
2. **Rewriter**: `PathRewriter` from the relocation table; name oracles from the source
   volume (real 8.3 names) chained with the image listing + the relocated names (D-008).
3. **Hives**, built now, not at convert time: SOFTWARE (D-009) and SYSTEM (D-012, with the
   D-011 launcher armed) on top of the image's hives, each user's NTUSER.DAT/UsrClass.dat
   rewritten in place. Each is serialized and its SHA-256 + size go into the plan. SAM and
   SECURITY are copied byte-identical (§6.6). `convert` rebuilds the hives from the same
   inputs and refuses on any hash difference (D-013).
4. **Ops**, in fixed phases: `prepare` (state dirs, write plan, back up boot files) →
   `move_aside` (renames into `preserved`; pagefile/hiberfil/swapfile deleted, Windows
   re-creates them) → `apply_image` → `set_aside` → `carry` → `dos_names` (8.3 names of
   renamed entries restored) → `hives` (image hives + logs set aside, ours written; the
   user's originals renamed `*.x2x-x86`) → `boot` (`bootmgr` from `Windows\Boot\PCAT`, BCD
   check; untested) → `firstboot` (payload, `State.ini` = `IMAGE_STATE_COMPLETE`) →
   `seal`. Every op has `id` (`00001`…), `phase`, `kind`, its args and an `undo` record;
   rollback replays the undo records in reverse.

The document is canonical JSON (sorted keys, stable op order), so two plans of the same
machine diff cleanly and `plan.sha256` covers it. It also carries the source identity, the
image (path/index/edition/build), the file plan summary, each hive build's report
(carried, rewritten, not carried with reason codes, conflicts, first-boot actions),
first-boot actions and warnings. `--keep-hives` writes the built hives next to it for
inspection (`regedit` Load Hive, or hivexsh).

## 4. Safety model

- **Dry-run by default.** `convert` refuses without `--execute`, and
  `--backup-verified <evidence>` where evidence is a path to an image file or
  a free-text attestation that is recorded in the journal. It also re-runs
  assess and refuses if anything moved to `blocker` since the plan was made,
  and refuses if `plan.sha256` doesn't match.
- **Supported matrix enforced in code** (§5). Anything outside it is refused
  with the LIMITATIONS.md reason code.
- **Reversible operations only, until finalize:**
  - same-volume renames (MFT record preserved: ACLs, ADS, reparse, hard links;
    short names re-set explicitly on Linux, D-005);
  - copies, never moves, out of the preserved OS where files are small
    (System32 third-party DLLs, fonts) so `preserved\Windows` stays byte-identical;
  - original hives are never modified (they're inside `preserved\Windows`);
    profile hives (NTUSER.DAT/UsrClass.dat) are renamed to `*.x2x-x86` and new ones written;
  - boot files backed up before being replaced.
- **Journal:** one JSON line per completed op with everything needed to undo
  it (old/new path, DOS names, hashes of overwritten small files), fsync'd.
  An op is first logged as `begin`, then `done`; rollback undoes `done` ops in
  reverse and inspects any `begin`-without-`done` op.
- **Never delete user data.** The only deletions before finalize are files we
  created, pagefile/hiberfil/swapfile (OS-owned, re-created), and the x64
  image's own copies of things we replace (e.g. its `Users\Public` if we keep
  the original).

## 5. Assessment (M1)

Read-only. Two collectors produce the same `Facts` model, then one classifier
runs everywhere.

**Compatibility checks** (blockers unless noted):

| Check | Source (live / offline) | Notes |
|---|---|---|
| CPU long mode, CX16, LAHF/SAHF, PREFETCHW | CPUID via executable-memory shim (live); `/proc/cpuinfo` (Linux, only if the disk's machine is the one running); otherwise *unknown* with the CPU name from `SYSTEM\...\Enum\ACPI` | PREFETCHW: Intel CPUs before Broadwell don't report it in CPUID, yet run Win10 x64 fine. We block only on missing LM/CX16/LAHF, and on missing PREFETCHW for non-Intel vendors; Intel + no PREFETCHW bit = pass with note. **[TR on old hardware later]** |
| Firmware/boot mode | `firmware_type` env / GetFirmwareType (live); MBR vs GPT + BCD (offline) | IA32 UEFI = blocker; any UEFI/GPT = out of scope v1 |
| Edition/build | SOFTWARE\Microsoft\Windows NT\CurrentVersion (EditionID, CurrentBuild, UBR, InstallationType, BuildLabEx) | 19045 (22H2), 14393 (LTSB 2016), 17763 (LTSC 2019), 19044 (LTSC 2021). Insider (BuildLab contains `rs_prerelease`/`fe_release` etc. or flighting keys) = refused |
| Architecture | `PROCESSOR_ARCHITECTURE` in SYSTEM\...\Session Manager\Environment; presence of `SysWOW64` | must be x86 |
| BitLocker | `-FVE-FS-` boot sector signature (offline); manage-bde/WMI (live) | refuse |
| Dynamic disk / multiboot | partition type 0x42; multiple OS loader entries in BCD; other Windows dirs | refuse |
| Hibernation / Fast Startup | hiberfil.sys header (`HIBR`/`WAKE`/`RSTR` = hibernated; zeroed = clean); HiberbootEnabled | hibernated = refuse |
| NTFS dirty bit | $Volume info (offline: parse the volume flags) / fsutil (live) | refuse |
| Free space | volume free vs. estimate (x64 image size + hives + slack) | refuse if short |
| Boot storage controller | PnP IDs of the controller in the boot path (SYSTEM\...\Enum, via the boot disk's service and parent) vs. x64 inbox INFs in the target image's `Windows\INF` (+ supplied drivers) | not covered = blocker unless `--driver` supplied |
| Dirty hives | base-block sequence numbers | dirty → replay logs (read-only, in memory); fail = refuse |
| Pending operations | `PendingFileRenameOperations`, `RebootPending`, CBS pending.xml | refuse: reboot first |

**Inventory**, each item with category `migrates | migrates_with_caveats |
wont_work | needs_action` and a stable reason code:

- Installed apps (Uninstall keys incl. per-user; MSI products incl. cached package presence)
- Services and drivers (by type, ImagePath/ServiceDll, start mode)
- 16-bit executables (scan Program Files, ProgramData, user profiles' AppData
  and Desktop, plus anything referenced by shortcuts/Run keys); NE/MZ-only/.COM
- In-process plugins that 64-bit hosts would load: shell extensions
  (ContextMenuHandlers, PropertySheetHandlers, ColumnHandlers,
  IconOverlayIdentifiers, ShellIconOverlayIdentifiers, CopyHookHandlers,
  DragDropHandlers, thumbnail/preview handlers, ShellServiceObjectDelayLoad,
  Browser Helper Objects), credential providers, print monitors/processors/drivers,
  Winsock LSPs and NSPs, IME/TSF TIPs, AppInit_DLLs, Winlogon notify, LSA
  packages/notification packages, password filters
- Scheduled tasks (non-Microsoft), Run/RunOnce, file associations, fonts,
  printers, ODBC DSNs, environment variables, COM+ applications, UWP apps
- AV/VPN/firewall products (security center + known driver classes) → `needs_action: uninstall first`

The JSON is versioned (`schema_version: "1.0"`, schema file in
`x2x/schema/`); additive changes bump the minor version, breaking changes the
major. Rehome consumes `items[] where category == "wont_work"`.

## 6. Registry

### 6.1 Redirection map (Win7+ semantics) [design; verify against oracle TR-002]

From "Registry Keys Affected by WOW64". Physical layout on x64:

| x86 logical path | x64 physical location |
|---|---|
| `HKLM\SOFTWARE\*` (default) | `HKLM\SOFTWARE\WOW6432Node\*` |
| `HKLM\SOFTWARE\Classes` | shared (same path), **except** `CLSID`, `Interface`, `DirectShow`, `Media Type`, `MediaFoundation` → `HKLM\SOFTWARE\Classes\WOW6432Node\<same>` |
| `HKLM\SOFTWARE\Classes\AppID`, `TypeLib`, ProgIDs, file types, `PROTOCOLS` | shared (TypeLib registrations carry `win32`/`win64` subkeys already) |
| Shared under SOFTWARE: `Clients`, `Policies`, `RegisteredApplications`, `Microsoft\COM3`, `Cryptography\Calais\{Current,Readers}`, `Cryptography\Services`, `CTF\SystemShared`, `CTF\TIP`, `DFS`, `Driver Signing`, `EnterpriseCertificates`, `EventSystem`, `MSMQ`, `Non-Driver Signing`, `Notepad\DefaultFonts`, `OLE`, `RAS`, `RPC`, `Shared Tools\MSInfo`, `SystemCertificates`, `TermServLicensing`, `TransactionServer`, `Windows\CurrentVersion\{App Paths, Control Panel\Cursors\Schemes, Explorer\AutoplayHandlers, Explorer\DriveIcons, Explorer\KindMap, Group Policy, Policies, PreviewHandlers, Setup, Telephony\Locations}`, `Windows NT\CurrentVersion\{Console, FontDpi, FontLink, FontMapper, Fonts, FontSubstitutes, Gre_Initialize, Image File Execution Options, Language Pack, NetworkCards, Perflib, Ports, Print, ProfileList, Time Zones}` | same path |
| `HKCU\Software` (NTUSER.DAT) | shared, except `HKCU\Software\Classes` subkeys below |
| `HKCU\Software\Classes` (= UsrClass.dat root) | shared except `CLSID`, `Interface`, `DirectShow`, `Media Type`, `MediaFoundation` → `UsrClass.dat\WOW6432Node\<same>` |
| `HKLM\SYSTEM` | not redirected |

"Subkeys inherit the parent's behavior unless listed." Implementation:
`x2x/hive/wow64map.py` as data + a longest-prefix lookup, with tests per row.
Ground truth comes from the oracle VM: install the same app natively on x64,
diff `clean→corpus` there and `clean→corpus` on x86, and check our mapping
produces the oracle's layout (TR-002).

Some shared keys have per-architecture *values* inside them (e.g. App Paths
entries pointing into Program Files): the path rewriter handles those (§6.4).
Shared keys that x64 Windows itself owns (Fonts, Time Zones, Print, Perflib,
ProfileList, …) are merged value-by-value, never replaced.

### 6.2 Ownership: third-party vs Windows

Only third-party data is transplanted; Windows-owned data comes from the
x64 image. Classification, in order:

1. **Path rules** (data file `x2x/data/ownership-rules.json`): subtrees that are
   always Windows-owned (CBS, SideBySide, WindowsUpdate, Appx, WinSxS-related,
   Windows Defender, Store, …), always third-party (non-Microsoft vendor roots), or
   need special handling (§6.5).
2. **Baseline diff:** a key/value present in the source but not in a clean
   baseline of the same build and edition (x86 `clean` fixture) is third-party
   or user state. A key present in both with different values is a *setting*
   (user/admin configuration of a Windows component) and is carried only if
   the key is on the settings allowlist (e.g. Explorer policies, time zone,
   computer name), never wholesale.
3. **CU drift:** the source's UBR may differ from the baseline's. Keys added by
   cumulative updates show up as "not in baseline". Mitigations: (a) Microsoft
   publisher heuristics: keys whose values reference only `%SystemRoot%`/inbox
   paths and that also exist in the x64 target image are Windows-owned; (b)
   per-UBR baselines when available (the collector makes adding one cheap);
   (c) anything still ambiguous under a Microsoft-owned path goes to the report
   as `migrates_with_caveats` and is *not* carried by default.
4. Everything else that's unknown and under a redirected tree is carried
   (conservative for apps: a missing key breaks an app, an extra key rarely does).

### 6.3 Hive build strategy per hive

| Hive | Strategy |
|---|---|
| SOFTWARE | Start from the x64 image's SOFTWARE (Overlay). Graft third-party subtrees from x86 SOFTWARE into their x64 location per §6.1 with value rewriting (§6.4). Merge selected shared keys value-by-value. |
| SYSTEM | Start from the x64 image's SYSTEM. **Never wholesale.** Carry: ComputerName (both keys + Tcpip Hostname/NV Hostname), TimeZoneInformation, LSA boot key (§6.6), third-party Win32 user-mode services (§8) with rewritten ImagePath (and their SafeBoot entries), `MountedDevices` from the source (same disks: D-012), event-log sources, firewall rules (`SharedAccess\Parameters\FirewallPolicy\FirewallRules` third-party entries with rewritten app paths), Session Manager\Environment additions (rewritten; PATH-like lists merged item by item), `Control\Print` → captured for first-boot recreation, LanmanServer shares, Session Manager\PendingFileRename = refused at assess. Network adapter config → captured (§6.7). System locale → first boot (`Set-WinSystemLocale`). Three-way merge against the x86 baseline: D-012. Code: `x2x/plan/system.py`. |
| SAM, SECURITY | Transplanted **as-is** from x86 (byte-identical copies of clean hives), together with the boot key (§6.6). |
| DEFAULT (`.DEFAULT` user) | x64 image's. |
| User NTUSER.DAT | Kept (renamed original + rewritten copy): Overlay on the user's own hive with value rewriting under `Software` (shared on x64). Windows-owned per-user state that encodes x86 paths gets rewritten, not dropped. |
| User UsrClass.dat | Same, plus move redirected Classes subkeys (§6.1) under `WOW6432Node`. |
| Default profile NTUSER.DAT | x64 image's (new users get x64 defaults). |
| System profiles (S-1-5-18/19/20) | x64 image's, plus third-party entries carried like user hives. |
| BCD | §10. |
| COMPONENTS, DRIVERS, ELAM, BBI | x64 image's. Never carried. |

Profile list (`ProfileList`) is shared and lives in SOFTWARE: entries for
real user SIDs are carried with their `ProfileImagePath`, flags and state;
Windows-owned entries (S-1-5-18/19/20) come from x64. `MachineGuid`
(`SOFTWARE\Microsoft\Cryptography`) is carried (licence managers key off it).

### 6.4 Path rewriting

`x2x/core/paths.py`: a rule-driven rewriter for REG_SZ, REG_EXPAND_SZ,
REG_MULTI_SZ (each item), and text files (exact-match mode only).

- Mapping table (applied to a *normalized* view: case-insensitive, `/`→`\`):
  - `C:\Program Files\X…` → `C:\Program Files (x86)\X…` when X was relocated
    (from the plan's relocation map, not blindly: Windows-owned subfolders such as
    `Internet Explorer`, `Windows Defender`, `Common Files\microsoft shared` stay)
  - same for `Common Files`
  - `C:\Windows\System32\<f>` → `C:\Windows\SysWOW64\<f>` **only** for files
    the plan relocated there (third-party DLLs/OCX), except the exempt dirs
    `drivers\etc`, `spool`, `catroot`, `catroot2`, `DriverStore`, `LogFiles` [verified in docs]
- Forms handled: drive-letter paths; `%ProgramFiles%`, `%CommonProgramFiles%`,
  `%SystemRoot%\System32`, `%windir%\system32`, `%SystemDrive%\Program Files`
  (env forms stay env forms: `%ProgramFiles%` becomes `%ProgramFiles(x86)%`,
  mirroring what WOW64's own registry redirector does for 32-bit writers);
  quoted paths; paths with arguments (`"C:\…\x.exe" /arg`, unquoted
  `C:\…\x.exe /arg` resolved by longest existing prefix); `file:///` URLs;
  `\\?\` and `\??\` prefixes; `@C:\…\x.dll,-101` resource refs.
- **8.3 forms** (`C:\PROGRA~1\FOO~1\x.exe`): resolved component by component
  against the *source* volume's short names to a long path, mapped, then
  re-shortened against the *target* volume's actual short names (so
  `PROGRA~1` typically becomes `PROGRA~2`). If any component can't be
  resolved, the value is left alone and logged. Never guess `~N`.
- REG_BINARY / REG_NONE / others: never rewritten; scanned for UTF-16 and
  ANSI path candidates and logged (report section "binary values that mention
  relocated paths").
- Every rewrite is recorded (hive, key, value, before, after) in the plan, so
  it's reviewable and diffable.

### 6.5 Special cases with explicit rules

- **COM registration:** 32-bit InprocServer32/LocalServer32 under
  `Classes\CLSID` → `Classes\WOW6432Node\CLSID`; `Interface` → WOW6432Node
  (proxy/stub CLSIDs keep working because the CLSID moves too). AppID and
  TypeLib shared. A CLSID that exists in the x64 image (Windows-owned) is
  never overwritten.
- **COM+ catalog** (`%windir%\Registration`, `Microsoft\COM3`): x64's (KB 2481190).
- **MSI** (`Classes\Installer`, `Microsoft\Windows\CurrentVersion\Installer\UserData`):
  shared keys; component key paths are rewritten with the same rules so
  repair/uninstall find files. `C:\Windows\Installer\*.msi/*.msp` (cached
  packages) are copied into the new Windows. Verified at first boot by
  `MsiQueryProductState` + `MsiGetComponentPath` for every product [design].
- **SxS (VC++ 2005/2008, other x86 WinSxS assemblies):** the x64 image
  already carries many x86 assemblies for WOW64. For each x86 assembly in the
  source's WinSxS that the x64 image lacks: if an MSI/redist installed it
  (cached package present), reinstall at first boot; otherwise report
  `migrates_with_caveats`. We don't copy WinSxS directories (CBS would treat
  them as corruption).
- **Uninstall entries** (`...\CurrentVersion\Uninstall`): redirected; carried
  to WOW6432Node with rewritten `UninstallString`, `InstallLocation`,
  `DisplayIcon`, `QuietUninstallString`.
- **Run/RunOnce/App Paths:** Run is redirected (→ WOW6432Node\…\Run; WOW64
  explorer runs both views); App Paths shared (rewrite values).
- **Environment** (`Session Manager\Environment`, user `Environment`): merge;
  PATH items rewritten; x64 defaults for Windows-owned variables
  (`PROCESSOR_ARCHITECTURE` etc.).

### 6.6 SAM / SECURITY / LSA boot key

The SAM's password hashes and SECURITY's LSA secrets (DPAPI_SYSTEM, cached
domain logons, machine account password, service account passwords, …) are
encrypted with keys derived from the **boot key**, stored scrambled in the
class names of `SYSTEM\ControlSet00N\Control\Lsa\{JD,Skew1,GBG,Data}`. So:

1. Copy SAM and SECURITY from x86 unchanged.
2. In the new SYSTEM (x64 base), set the class names of those four keys in
   **every** control set referenced by `Select` to the x86 values (our writer
   supports class names; hivex can't) [verified in unit tests; boot [TR-003]].
3. Carry `Control\Lsa` third-party values (notification/authentication
   packages are flagged as plugins; `LsaCfgFlags`, `RunAsPPL` etc. carried as settings).
4. Carry DPAPI machine keys: `%windir%\System32\Microsoft\Protect\S-1-5-18\`
   (both `User\` and machine keys) copied to the new System32; the systemprofile
   (`System32\config\systemprofile`) DPAPI and credentials folders likewise.
   Without these, scheduled-task credentials, Wi-Fi keys and machine-scope
   DPAPI blobs break.

Verification at first boot: every local account can log on (non-interactive
check via `LogonUser` needs passwords, which we don't have, so instead: lsass
starts, `Get-LocalUser` enumerates, SAM-backed `net user` works, and the
test VM's throwaway account logs on in the runner) [TR-003].

### 6.7 Network configuration

Adapter config is keyed by interface GUIDs that change. The offline stage
captures, per adapter: MAC (from `Enum\...\Device Parameters` / NetCfgInstanceId
mapping), `Tcpip\Parameters\Interfaces\{GUID}` (static IPs, gateways, DNS, WINS,
DHCP flag), `Tcpip6` equivalents, connection name, and Wi-Fi profiles
(`ProgramData\Microsoft\Wlansvc\Profiles`, DPAPI-protected → valid because the
DPAPI machine keys come along). First boot reapplies static settings to the
adapter with the same MAC via `New-NetIPAddress`/`Set-DnsClientServerAddress`.

## 7. Files

### 7.1 Relocation rules [implemented, M3: `x2x/data/file-rules.json`, `x2x/plan/files.py`]

The table below is the intent; `file-rules.json` is the authority (112 rules: 3
relocate, 6 merge, 13 replace, 90 never). Paths are volume-relative and the longest
match wins. Top-level entries the image also has are moved aside to `$X2X\preserved`
first; the rest of the root (data folders, `$Recycle.Bin`, ...) is never touched.

- **relocate**: walk the folder; entries that aren't Windows' go to `to` + the rest of
  the path (`Program Files\X` → `Program Files (x86)\X`, `System32\x.dll` → `SysWOW64\x.dll`).
- **merge**: the same with the path unchanged (`ProgramData`, `Users\<profile>`, `Windows\Fonts`, ...).
- **replace**: the source's entry wins and the image's is set aside to
  `$X2X\image-set-aside` (DPAPI `Protect`, `Credentials`, `Vault`, `Crypto` key stores,
  `drivers\etc\hosts`, `GroupPolicy`, `Users\Public`, ...).
- **never**: stays in `preserved`, listed in the plan, deleted only by `finalize`
  (`WinSxS`, `DriverStore`, `servicing`, `config`, `spool\drivers`, Defender, logs, ...).
  A `never` folder can hold a nested rule (e.g. `System32\drivers\etc\hosts` under
  `System32\drivers`), which still applies.
- **how**: `rename` is a same-volume move out of `preserved` (instant, nothing duplicated);
  `copy` keeps `preserved\Windows` byte-identical (anything carried out of `Windows\`).

| Source (x86) | Target (x64) | How |
|---|---|---|
| `Program Files\X` (third-party) | `Program Files (x86)\X` | rename (move) |
| `Program Files\X` (Windows-owned: e.g. `Internet Explorer`, `Windows Defender`, `Windows Mail`, `Windows Media Player`, `Windows NT`, `Windows Photo Viewer`, `Windows Portable Devices`, `WindowsPowerShell`, `Windows Sidebar`, `ModifiableWindowsApps`, `Common Files\Microsoft Shared\…` inbox parts) | from x64 image | not carried; old copy stays in `preserved` |
| `Program Files\Common Files\X` | `Program Files (x86)\Common Files\X` | rename |
| `ProgramData\X` (third-party) | `ProgramData\X` | rename into the new ProgramData (Windows-owned parts from image) |
| `Users\<profile>` | same | rename back after image apply |
| `Users\Public` | original kept, image's set aside | rename |
| `Windows\System32\<third-party file>` | `Windows\SysWOW64\<file>` | copy |
| `Windows\System32\{drivers\etc, spool, catroot*, DriverStore, LogFiles}` third-party content | same path (exempt from redirection) | copy, case by case (`drivers\etc\hosts` yes; spool drivers no) |
| `Windows\Fonts\<third-party>` | same | copy + registry merge |
| `Windows\Installer\*` (cached MSI/MSP) | same | copy |
| `Windows\<third-party>` (e.g. old apps that dumped into `%windir%`) | same | copy; flagged `migrates_with_caveats` |
| pagefile.sys, hiberfil.sys, swapfile.sys | deleted | re-created by Windows |
| `WinSxS`, `servicing`, `SoftwareDistribution`, Defender, CBS logs | x64's | not carried |

"Windows'" for files (as implemented) = present in the x86 baseline listing of the
same build at the source path, OR present in the x64 image at the destination, OR
(for relocations) present in the image at the source path (a native x64
`Program Files\Internet Explorer`). Everything else is third-party and carried.
Without a baseline the image alone decides, so x86-only Windows files get carried
as harmless extras (listed in the plan). Unknown Microsoft redistributables in
System32 (`msvcr100.dll`, `mfc42.dll` variants, `MSCOMCTL.OCX`) are third-party:
they go to SysWOW64 unless the image already has that name there, in which case
the image's copy wins (counted under `windows_owned` in the plan; the source's copy
stays in `preserved`). A file-vs-folder clash with the image is a `conflict`. Presence is by path only:
no hash or version comparison yet, so a third-party *update* of a file the
baseline also has (an app that replaced an inbox DLL) is not carried
(LIMITATIONS.md). Versions are a planned refinement once oracle data shows it matters.

### 7.2 Exemptions from the file system redirector

`%windir%\system32\{catroot, catroot2, driverstore, drivers\etc, logfiles, spool}`
(Win7+) [verified in docs]. 32-bit apps that wrote there on x86 wrote to the
real directory, and on x64 they'll still see the real directory, so those
files keep their path.

### 7.3 Text and binary references

- `.lnk`: parse (MS-SHLLINK) in pure Python; rewrite LinkInfo local base
  path, relative path, working dir, icon location, and the
  `EnvironmentVariableDataBlock`; the IDList is regenerated only for simple
  filesystem paths, otherwise left and logged (Windows re-resolves via the
  tracker / LinkInfo) [design; tests on synthetic + Windows CI-created .lnk].
- Scheduled task XML (`Windows\System32\Tasks\…`): `Exec\Command`,
  `Arguments`, `WorkingDirectory` rewritten. Tasks are re-registered at first
  boot from the rewritten XML (TaskCache binary blobs aren't hand-built).
  Tasks with stored passwords: credentials are in the SYSTEM vault, which comes
  along with DPAPI keys; re-registration without the password would lose them,
  so for those we instead carry the TaskCache keys and patch the `Actions`
  blob paths [design; decision pending oracle test TR-004].
- ini/config/text: exact-match rewriting only, every change logged.
- Service ImagePaths, Uninstall strings, App Paths: registry rules (§6.4).

## 8. Services and drivers

| Kind (ServiceType / ImagePath) | Action |
|---|---|
| Win32 own/share process (0x10/0x20), third-party, exe ImagePath | carry with rewritten ImagePath; 32-bit exe runs under WOW64 |
| svchost-hosted with `Parameters\ServiceDll` third-party | `wont_work: service.svchost_dll` (64-bit svchost can't load it); not carried |
| Kernel (0x1), filesystem (0x2), adapter/recognizer drivers, filter drivers (UpperFilters/LowerFilters entries in Class keys) | `wont_work: driver.kernel_x86` unless an x64 driver is supplied (`--driver path/to.inf`) |
| Windows-owned services | from x64 image |

Filter driver references are never carried into the x64 SYSTEM (a missing
filter on a disk/volume class bricks boot). AV/VPN presence → assess says
`needs_action: uninstall before conversion`.

## 9. Backends

```python
class VolumeFS(Protocol):
    def exists(rel) / stat(rel) -> Stat(attrs, size, times, dos_name, reparse_tag)
    def listdir(rel) -> list[Entry]          # long + short names
    def read(rel) -> bytes / open(rel)
    def write_new(rel, data)                 # never overwrites
    def rename(src, dst)                     # same volume, preserves MFT record
    def set_dos_name(rel, short) / get_dos_name(rel)
    def copy(src, dst)                       # full metadata (SD, ADS, attrs) via backup APIs / ntfs-3g xattrs
    def delete_created(rel)                  # only paths the journal says we created
    def free_space()
```

- **Windows (WinPE):** `MoveFileExW`, `SetFileShortNameW` (needs SeRestorePrivilege, WinPE is SYSTEM),
  `FindFirstFileExW`/`GetFileInformationByHandleEx` for short names,
  `BackupRead`/`BackupWrite` for metadata-faithful copies. # UNTESTED-ON-WINDOWS
- **Linux:** ntfs-3g FUSE mount (`streams_interface=windows`), `rename(2)`,
  `system.ntfs_dos_name` / `system.ntfs_attrib` / `system.ntfs_acl` /
  `system.ntfs_reparse_data` xattrs; copies via read/write + xattr copy.
  wimlib apply needs the volume unmounted, so the stage is:
  mount → move aside → unmount → wimlib apply → mount → rest.
- **Recording backend:** for dry-run and tests; asserts preconditions without writing.

## 10. Boot (BIOS/MBR only in v1)

Chain: MBR code → active partition VBR (NTFS boot code) → `bootmgr` →
`\Boot\BCD` → `\Windows\system32\winload.exe` → kernel. MBR/VBR code is
architecture-neutral and untouched.

Hypothesis to verify (**TR-003**): the existing BCD works with the x64
`bootmgr`, because the loader path `\Windows\system32\winload.exe`,
`systemroot \Windows` and the partition device stay the same. Plan:
1. Back up `bootmgr`, `Boot\` (incl. BCD and its logs) from the active
   partition to `\$X2X\state\boot-backup`.
2. Replace `bootmgr` and `Boot\` resources (fonts, `bootmgr.efi` not used,
   memtest, locale `*.mui`) with the x64 image's `Windows\Boot\PCAT\*` (what
   `bcdboot /f BIOS` would copy), keep the BCD store.
3. Check the BCD offline with our hive reader: the default loader's device /
   path / systemroot, `{resumeobject}` (winresume path same), remove
   `recoverysequence` until WinRE is re-enabled at first boot.
4. Fallback if the hypothesis fails: generate a fresh BCD (WinPE: `bcdboot
   C:\Windows /s <active> /f BIOS`; Linux: write the BCD hive with our writer
   from a template captured from the oracle) [design].

**WinRE:** the x64 install image contains `Windows\System32\Recovery\Winre.wim`.
Offline: back up the x86 `Winre.wim` (from wherever `ReAgent.xml` says) and
remove the old recovery BCD entry; first boot runs `reagentc /enable` against
the x64 Winre.wim, which re-creates the recovery entry and copies it to the
recovery location. Verified by `reagentc /info` [TR-003].

**Boot-critical storage driver:** assess matches the boot controller's
hardware IDs against `[Models]` sections of the x64 image's inbox INFs
(`Windows\INF\*.inf` read straight out of the WIM with wimlib) and against
supplied drivers. Covered = the inbox driver's service gets `Start=0` in the
new SYSTEM's control set if Windows hasn't already (it normally has for
storahci/stornvme/iaStorAV etc. via the image's critical device handling) [TR-003].

## 11. First-boot stage [design, M4]

Launcher: registered offline in the new SYSTEM hive. Candidates (one will be
picked by TR-004, both are cheap to try in one VM run):
- `HKLM\SYSTEM\Setup` `CmdLine` + `SetupType=2`: runs as SYSTEM before logon,
  blocks the logon UI until done, no extra binary. This is how Windows setup
  runs its own specialize steps.
- A service wrapper (like virt-v2v's rhsrvany) if CmdLine proves unsuitable.

The image's own specialize/OOBE never runs (D-011): the SYSTEM build replaces
`Setup\CmdLine` (`oobe\windeploy.exe` in the image) with ours and sets
`OOBEInProgress=0`; the offline stage marks `ImageState` complete (SOFTWARE and
`%windir%\Setup\State\State.ini`), so a launcher failure can't fall into OOBE.

Steps (each idempotent, logged to `\$X2X\state\firstboot\log.txt`, results to JSON):
1. Clear the launcher first (so a crash can't loop the machine).
2. PnP: let device install finish (`pnputil /scan-devices`, wait for no pending installs);
   install supplied x64 drivers (`pnputil /add-driver … /install`).
3. Network: reapply captured static configs by MAC.
4. COM/MSI: `regsvr32` (SysWOW64) for relocated self-registering DLLs/OCX that the plan marks;
   MSI products: verify; reinstall VC++ 2005/2008 x86 redists from cached packages if missing.
5. Scheduled tasks: register from rewritten XML.
6. Printers: recreate queues with x64 drivers (inbox/supplied), same names/ports.
7. Fonts: register carried fonts (`AddFontResource` is unnecessary after reboot; registry merge already done).
8. Product key: if one was decoded from `DigitalProductId`, `slmgr /ipk`; record `slmgr /dli` and `/xpr`.
9. WinRE: `reagentc /enable`.
10. Verification (§12), report, screenshot per app.
11. System locale, if the plan lists one (`Set-WinSystemLocale`; needs the reboot below).
12. Mark setup complete (`SystemSetupInProgress=0`, `SetupType=0`, `ImageState`), D-011.
13. Reboot once if anything requires it.

## 12. Verification

- **Offline (both runtimes, end of convert):** every hive we wrote loads with
  our reader and passes `check_structure`; journal complete; every moved
  directory exists at its destination; spot-hash N files per relocated app.
- **First boot (Windows):** services in the plan exist and the auto-start ones
  run; each migrated app's main exe launches (32-bit, from Program Files (x86))
  and survives 10 s; screenshot; COM objects instantiate via `CreateObject`
  from 32-bit `SysWOW64\cscript.exe`; MSI products report `INSTALLSTATE_DEFAULT`;
  local users/groups/SIDs match the source; ProfileList paths exist; MachineGuid,
  computer name, time zone match; activation state recorded.
- Output: `verify.json` + `verify.html` with pass/fail per item, copied to
  `C:\$X2X\state\` and (in the lab) to the results bundle.

## 13. Finalize and rollback

- **finalize:** only after a successful verify (or `--force`): delete
  `\$X2X\preserved` and `boot-backup`; keep state JSON/logs. Irreversible, so it
  asks for confirmation and records it.
- **rollback (from WinPE or Linux):** replay the journal's undo records in
  reverse: delete only files/dirs the journal says we created; rename moved
  entries back; restore renamed profile hives; restore `bootmgr`/`Boot\`/BCD;
  restore the x86 WinRE. Then verify against the pre-conversion manifest
  stored in the journal (hashes of hives, boot files, and a sample of moved files).
  Rollback must work after a crash mid-convert (journal `begin` without `done`).

## 14. Hive writer: residual risks

- Name collation above U+007F uses Python's single-character uppercase as an
  approximation of the NLS upcase table. Key names with such characters are
  rare (we've seen none in Windows-owned keys); Windows CI checks lookups by name.
- Big data: every `db` segment cell is allocated with the full 16344 bytes
  (CM_KEY_VALUE_BIG), the last one zero-padded. With a short last cell, Windows
  loaded the hive but silently deleted the value (self-healing) and libhivex
  read only 16344 bytes; with full cells both read 16345. Windows' own layout
  (via RegSaveKeyEx latest format) is printed by `test_we_read_windows_written_hive`.
- **Self-healing:** Windows "repairs" many invalid cells at load time by
  deleting them, so a successful load proves nothing. Every Windows test
  compares the full content Windows sees against ours.
- `MAX_LEAF_ENTRIES` (511) is our choice; Windows reads any leaf size.
- **Verified on Windows (CI, 2026-12-04):** RegLoadAppKey loads every writer
  feature in isolation (values incl. inline/empty/big data at 16344/16345 bytes,
  class names, 1300-subkey `ri` lists, Latin-1 and UTF-16 names, minor 3 and 5),
  and our rewrite of hives Windows itself wrote. It rejects (ERROR_BADDB) any hive
  whose keys use more than one security descriptor: that's RegLoadAppKey's
  documented rule for app hives, not a writer bug. Multi-descriptor hives (every
  real SYSTEM/SOFTWARE/SAM/SECURITY) are therefore tested with RegLoadKey under
  HKLM (SeRestore/SeBackup privileges), and x2x must never use RegLoadAppKey on
  them. `tests/windows/hive_diag.py` reproduces the bisection.
- We drop key access bits and the `Last reorganized timestamp`'s meaning
  (copied verbatim); Windows recomputes access history.

## 15. Testing

1. **This container:** unit + golden tests (hive round-trips, hivex cross-check,
   log replay, path rewriting, plan generation), synthetic NTFS volumes built
   with mkntfs + wimlib (NTFS-3G mode, no mount) and FUSE ntfs-3g mounts for the
   Linux backend.
2. **GitHub Actions windows-latest:** Windows hive loading (`RegLoadAppKey`),
   collector smoke test, PowerShell parsing, .lnk handling, Windows backend unit tests.
3. **Proxmox:** golden x86 + oracle x64 VMs (docs/PROXMOX.md), fixtures, the
   automated runner (M4).
4. **Bare metal** (M7).
