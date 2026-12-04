# LIMITATIONS.md

What x2x can't carry from 32-bit to 64-bit Windows 10, and why. This list is
also produced per machine by `x2x assess` (category `wont_work`), with a
stable reason code (in brackets) so other tools (e.g. Rehome) can consume it.

## Hardware and firmware (blockers, the machine can't run x64 Windows at all)

| Reason code | What | Why |
|---|---|---|
| `cpu.no_long_mode` | CPU without x86-64 (Atom N270/N280, Pentium M, Core Duo/Solo, early P4, Athlon XP…) | x64 Windows needs long mode. Nothing to do. |
| `cpu.no_cmpxchg16b` | CPU without CMPXCHG16B (CX16): first-generation Athlon 64/Opteron, some early 64-bit P4/Pentium D | Windows 8.1+ x64 requires it; the kernel refuses to boot. |
| `cpu.no_lahf_sahf` | CPU without LAHF/SAHF in long mode: early Athlon 64, early 64-bit P4 (Prescott 2M/Nocona era) | Same: required since Windows 8.1 x64. |
| `cpu.no_prefetchw` | CPU without PREFETCHW | Required since Windows 8.1 x64. **Caveat:** Intel CPUs before Broadwell don't set the CPUID bit but Windows still runs on them. The assessor only blocks on this for non-Intel CPUs and says so (see DESIGN.md §CPU). |
| `firmware.uefi_ia32` | 32-bit UEFI firmware (Bay Trail/Cherry Trail-era tablets and some cheap laptops) | x64 Windows needs x64 UEFI or legacy BIOS boot. These machines usually have no CSM. |
| `storage.no_inbox_x64_driver` | The boot storage controller isn't covered by an inbox x64 driver (and no driver was supplied) | x64 Windows would bugcheck 0x7B INACCESSIBLE_BOOT_DEVICE. Supply an x64 driver with `--driver`. |

## Out of scope for v1 (refused with a reason, not impossible in principle)

| Reason code | What |
|---|---|
| `scope.bitlocker` | BitLocker or device encryption on the OS volume. Decrypt first. |
| `scope.dynamic_disk` | Dynamic disks. |
| `scope.multiboot` | More than one OS in the BCD / on the disk. |
| `scope.hibernated` | Hibernated volume (hiberfil.sys in use) or Fast Startup hybrid shutdown. Boot it and do a full shutdown (`shutdown /s /t 0`). |
| `scope.dirty_volume` | NTFS dirty bit set. Run chkdsk first. |
| `scope.insider` | Insider/preview builds. |
| `scope.source_arch` | Source isn't x86 (x64→x86 isn't a thing we do). |
| `scope.source_version` | Windows 7/8/8.1 sources, Windows 11, or a build outside the supported matrix. |
| `scope.gpt` | GPT disks / UEFI boot (v1 is BIOS/MBR only; no MBR→GPT conversion). |
| `scope.target_build_older` | Target image is an older build than the source. |
| `scope.edition_mismatch` | Target image is a different edition than the source. |
| `scope.pending_reboot` | Pending updates / file rename operations. Reboot and shut down fully first. |
| `scope.dirty_hive` | A registry hive is unreadable, or dirty with transaction logs that can't be replayed. |
| `scope.free_space` | Less free space than the x64 system needs (default 20 GiB, or 110% of the target image + 2 GiB; pagefile/hiberfil/swapfile count as free since they're deleted). |
| `scope.no_windows` | No Windows installation found at the given root. |
| `scope.edition` | Editions outside Home/Pro/Enterprise/Education/LTSB/LTSC (e.g. IoT Enterprise non-LTSC, Server, Team). |
| `scope.domain_joined` | Not refused: domain-joined machines are **beta** (machine account and cached logons carried, unverified until TR-003 includes a domain). |

After conversion a machine can upgrade to Windows 11 normally if its hardware
qualifies (x2x doesn't do that).

## Software that can't come across (per item, reported by `assess`)

| Reason code | What | Why | Alternatives |
|---|---|---|---|
| `x16.ne_executable`, `x16.dos_mz`, `x16.com`, `app.is_16bit` | 16-bit Windows (NE) and DOS (MZ-only, .COM) programs | x64 Windows has no NTVDM. | otvdm/winevdm (Win16), DOSBox(-X) (DOS), or a 32-bit Windows VM (e.g. via Rehome). |
| `driver.kernel_x86` | 32-bit kernel drivers: AV, VPN, virtual drives, copy protection, licence dongles, hardware utilities, filesystem/filter drivers | x64 kernels load only x64 drivers (and they must be signed). | Install the vendor's x64 version after conversion, or supply an x64 driver to x2x. |
| `inproc.shell_extension` | 32-bit Explorer shell extensions (context menus, icon/overlay handlers, property sheets, column handlers, preview/thumbnail handlers) | 64-bit Explorer can't load a 32-bit DLL. They still work inside 32-bit apps' file dialogs. | Vendor x64 version. |
| `inproc.credential_provider` | 32-bit credential providers / GINA replacements | LogonUI is 64-bit. | Vendor x64 version. |
| `inproc.print_driver`, `inproc.print_processor`, `inproc.print_monitor` | 32-bit printer drivers, print processors, port monitors | The spooler is 64-bit; printer drivers must be x64. | Install the x64 driver; x2x recreates the queue at first boot if an x64 driver for the same model is available (inbox or supplied). |
| `inproc.ime_tsf` | 32-bit IMEs / TSF text services | Run in 64-bit processes too (only usable in 32-bit apps). | Vendor x64 version. |
| `inproc.winsock_lsp` | 32-bit Winsock LSPs / namespace providers | 64-bit processes need a 64-bit catalog entry; a half-registered LSP can break networking, so x2x does not carry them. | Vendor x64 version. |
| `inproc.lsa_package` | 32-bit LSA authentication/notification/security packages and password filters | lsass is 64-bit and can't load them; a missing one can break logon, so x2x removes them from the Lsa lists and reports them. | Vendor x64 version. |
| `inproc.appcert_dll` | `AppCertDlls` entries (loaded into every process that calls CreateProcess) | Nearly every such process is 64-bit on x64; a 32-bit DLL there can only fail. Not carried. | Vendor x64 version. |
| `native.boot_execute` | Third-party `BootExecute` programs (antivirus boot-time scanners, defrag/cleanup at boot) | Native NT programs run before Win32 starts; x64 Windows can't run a 32-bit one. Not carried; Windows' own `autocheck autochk *` stands. | Vendor x64 version. |
| `inproc.winlogon_notify` | Legacy Winlogon notification DLLs | winlogon is 64-bit. | Vendor x64 version. |
| `service.svchost_dll` | Third-party `ServiceDll` services hosted in svchost | svchost is 64-bit on x64 and can't load a 32-bit ServiceDll. | Vendor x64 version. |
| `com.complus_catalog` | The COM+ catalog (`%windir%\Registration`) | Microsoft KB 2481190: an x86 COM+ catalog moved to x64 corrupts COM+. x2x keeps the x64 catalog; third-party COM+ applications must be re-imported (flagged `needs_action`). | Export/import with Component Services. |
| `store.uwp_app` | User-installed Microsoft Store / UWP / MSIX apps (per-arch packages) | Packages are architecture-specific and are re-provisioned by the x64 image; user-installed Store apps must be reinstalled from the Store. | Reinstall from Store. |

## Carried with caveats

| Reason code | What | Caveat |
|---|---|---|
| `inproc.appinit_dll` | AppInit_DLLs entries | Carried into the 32-bit view (`WOW6432Node`), so they load into 32-bit processes only, and not at all when Secure Boot is on. |
| `inproc.bho` | Browser helper objects | Load only in 32-bit Internet Explorer. |
| `app.msi_no_cache` | MSI apps whose cached package is gone | They run, but repair/uninstall may ask for the original media (same as before conversion). |
| `app.has_kernel_driver`, `app.has_inproc_plugin` | Apps that ship a 32-bit driver or plugin | The app runs; the driver/plugin part doesn't (see above). |
| `printer.queue` | Printer queues | Recreated at first boot only if an x64 driver for the model is available. |
| `sxs.assembly` | Third-party / VC++ 2005/2008 x86 side-by-side assemblies | Reinstalled at first boot from their redistributable where x2x has one; otherwise reported. |
| `task.stored_credentials` | Tasks that run with a stored password | The credential vault is carried; unverified until TR-003. |

## Things that change but are carried over

- Network adapters get new GUIDs/instance IDs. Static IP/DNS/WINS settings are
  captured and reapplied at first boot to the adapter with the same MAC.
- Drivers for all hardware are re-detected from the x64 image's inbox drivers
  (plus any supplied). Devices that need a vendor driver need its x64 version.
- Windows Update history, CBS state, Defender state and the component store
  aren't carried (they're the new x64 OS's).
- Activation: if a product key is present it is reinstalled at first boot.
  Digital-licence (HWID) activation should reactivate on the same hardware, but
  this is **unverified** until the VM/bare-metal tests show it.

## Not carried in v1 (Windows-owned registry areas, `x2x/data/ownership-rules.json`)

- **Machine-wide compatibility-mode settings** (`AppCompatFlags` in HKLM). Per-user
  compatibility settings (HKCU) come along with the user's hive.
- **Third-party event log publishers/channels** (`WINEVT`): the app still logs, but
  Event Viewer may not render its messages until the app is repaired/reinstalled.
- **Defender settings and exclusions**: tamper-protected. Exclusions are listed
  for re-entry after conversion.
- **Third-party performance counters** (`Perflib`): re-registered only if the app
  does it itself (repair).
- **Changed Windows settings not on the allowlist** (e.g. a replaced `Winlogon\Shell`):
  the x64 default stands, and the plan lists each one under `settings_not_carried`.
- Without a clean x86 baseline of the same build, the SOFTWARE build uses the x64
  image as the baseline ("target-as-baseline" mode). Leftover x86-only Windows keys
  then end up, harmlessly, in `WOW6432Node`, and changed Windows settings can't be
  detected. The plan states which mode it used.

- **SYSTEM** (DESIGN §6.3): only identity, an allowlist of settings, third-party
  user-mode services, event-log sources, environment, firewall rules, shares and
  `MountedDevices` are carried. Hardware state (`Enum`, `Control\Class`), drivers,
  Windows' service configuration (except start-type changes, with a baseline) and
  network adapter settings come from the x64 image; adapters are reconfigured by
  MAC at first boot (§6.7). The **system locale** (language for non-Unicode
  programs) is reapplied at first boot with `Set-WinSystemLocale`, not by copying
  NLS keys.
- **Changed Windows settings in SYSTEM without a baseline**: in target-as-baseline
  mode a Windows service start type or a Windows firewall rule that differs from
  the x64 image can't be told apart from an x86/x64 difference, so the x64 value
  stands and the plan lists it (`differs_from_target_no_baseline`). With the
  golden-VM baseline they are carried.
- **The image's specialize/OOBE pass doesn't run** (D-011): the machine keeps its
  identity (SID, accounts, name) instead of being set up as new. Anything a
  Windows component would only do at specialize and that x2x's first-boot stage
  doesn't redo is a gap; TR-003 is where it shows up.

## Files (DESIGN §7.1, `x2x/data/file-rules.json`)

- **Third-party updates to inbox files** (D-014): an entry is Windows' if the x86
  baseline or the x64 image has the same path, without comparing hashes or versions.
  An app that replaced a Windows file in System32 with its own build (e.g. a newer
  `msvcr*.dll` with the same name) gets the x64 image's 32-bit copy from SysWOW64,
  not its own. The original stays in `$X2X\preserved` until finalize.
- **Without a baseline**, x86-only Windows files (in the x86 install but not in the
  x64 image) are carried as third-party. They're harmless and listed in the plan.
- **File/folder clashes** with the image (the source has a file where the image has
  a folder, or the reverse) are not carried: they're listed as `conflicts` and stay in
  `preserved`.
- **Everything under `never` rules** (component store, driver store, servicing,
  Defender, logs, spool drivers, the old config hives, ...) stays in
  `$X2X\preserved` and is deleted only by `finalize`.

## Rollback (D-015)

- `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` are deleted during conversion and
  not restored by rollback; the x86 Windows re-creates them at its next boot.
- `$X2X\state` (journal, plan, reports, boot-file backup) stays after a rollback as
  the record of what happened. Delete it by hand once you're satisfied.
- Rollback is possible until `finalize`, which deletes `$X2X\preserved`.

## Registry values left alone on purpose

- **Binary values** that contain a path to a relocated file are never edited.
  They are listed in the plan (`binary_mentions`).
- **8.3 paths** whose short name on the target is unknown, and **unquoted paths
  with spaces** where it can't be told where the name ends, are left as they were
  and listed. Short names are never guessed.

## Not yet verified (honest status)

Everything that touches Windows is unverified until a TEST-REQUESTS.md run
shows it. See STATUS.md for the current list.
