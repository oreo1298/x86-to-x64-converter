"""Stable reason codes for checks and inventory items (part of the assessment schema).

Every `wont_work` code must be documented in LIMITATIONS.md (enforced by a test).
Adding codes is a minor schema change; renaming/removing one is a major change.
"""
from __future__ import annotations

# check reason codes (blockers / out of scope)
CHECK_REASONS = {
    "cpu.no_long_mode": "The CPU has no 64-bit (x86-64) support.",
    "cpu.no_cmpxchg16b": "The CPU lacks CMPXCHG16B, required by Windows 10 x64.",
    "cpu.no_lahf_sahf": "The CPU lacks LAHF/SAHF in 64-bit mode, required by Windows 10 x64.",
    "cpu.no_prefetchw": "The CPU lacks PREFETCHW, required by Windows 10 x64.",
    "firmware.uefi_ia32": "32-bit UEFI firmware can't boot 64-bit Windows.",
    "storage.no_inbox_x64_driver": "The boot storage controller has no inbox x64 driver; supply one.",
    "scope.bitlocker": "BitLocker/device encryption is on. Decrypt the OS volume first.",
    "scope.dynamic_disk": "Dynamic disks aren't supported.",
    "scope.multiboot": "More than one operating system is installed.",
    "scope.hibernated": "Windows is hibernated or was shut down with Fast Startup. Boot it and run 'shutdown /s /t 0'.",
    "scope.dirty_volume": "The NTFS volume is marked dirty. Run 'chkdsk C: /f' first.",
    "scope.insider": "Insider/preview builds aren't supported.",
    "scope.source_arch": "The installation isn't 32-bit (x86) Windows.",
    "scope.source_version": "Only Windows 10 22H2 (19045) and LTSB/LTSC 2016/2019/2021 are supported.",
    "scope.gpt": "GPT/UEFI installations aren't supported in v1 (BIOS/MBR only).",
    "scope.target_build_older": "The target image is an older build than the installation.",
    "scope.edition_mismatch": "The target image is a different edition.",
    "scope.pending_reboot": "Windows has pending updates or file operations. Reboot (and shut down fully) first.",
    "scope.dirty_hive": "A registry hive is dirty and its transaction logs can't be replayed.",
    "scope.free_space": "Not enough free space on the OS volume for the x64 system files.",
    "scope.edition": "This edition isn't in the supported matrix (Home, Pro, Enterprise, Education, LTSB/LTSC).",
    "scope.domain_joined": "Domain-joined machines are beta: the machine account and cached credentials are carried but unverified.",
    "scope.no_windows": "No Windows installation found.",
}

# inventory item reason codes: code -> (default category, short reason, alternatives)
ITEM_REASONS: dict[str, tuple[str, str, list[str]]] = {
    "app.win32": ("migrates", "32-bit application; relocated to Program Files (x86) and runs under WOW64.", []),
    "app.msi": ("migrates", "32-bit MSI-installed application; Windows Installer registration is kept consistent.", []),
    "app.msi_no_cache": ("migrates_with_caveats", "MSI package isn't in the Installer cache; repair/uninstall may ask for the original media.", []),
    "store.uwp_app": ("wont_work", "Store/UWP app packages are architecture-specific; user-installed ones must be reinstalled.", ["Reinstall from the Microsoft Store."]),
    "app.is_16bit": ("wont_work", "The application's programs are 16-bit (Win16/DOS); x64 Windows has no NTVDM.", ["otvdm/winevdm (Win16)", "DOSBox / DOSBox-X (DOS)", "A 32-bit Windows VM (e.g. via Rehome)"]),
    "app.has_kernel_driver": ("migrates_with_caveats", "Application works but its 32-bit kernel driver won't load on x64.", ["Install the vendor's x64 version."]),
    "app.has_inproc_plugin": ("migrates_with_caveats", "Application works but its 32-bit plugin for 64-bit Windows components won't load.", ["Install the vendor's x64 version for full integration."]),
    "app.security_product": ("needs_action", "Antivirus/VPN/firewall products hook the kernel and don't survive an architecture change.", ["Uninstall before conversion; install the x64 version afterwards."]),
    "service.win32": ("migrates", "32-bit Win32 service; image path rewritten, runs under WOW64.", []),
    "service.svchost_dll": ("wont_work", "svchost-hosted ServiceDll: 64-bit svchost can't load a 32-bit DLL.", ["Install the vendor's x64 version."]),
    "driver.kernel_x86": ("wont_work", "32-bit kernel/filesystem/filter driver: x64 Windows loads only x64 drivers.", ["Install the vendor's x64 driver, or supply one to x2x with --driver."]),
    "driver.x64_supplied": ("migrates", "An x64 driver was supplied for this device.", []),
    "x16.ne_executable": ("wont_work", "16-bit Windows program (NE): x64 Windows has no NTVDM.", ["otvdm/winevdm", "A 32-bit Windows VM (e.g. via Rehome)"]),
    "x16.dos_mz": ("wont_work", "DOS program (MZ): x64 Windows has no NTVDM.", ["DOSBox / DOSBox-X", "A 32-bit Windows VM (e.g. via Rehome)"]),
    "x16.com": ("wont_work", "DOS .COM program: x64 Windows has no NTVDM.", ["DOSBox / DOSBox-X", "A 32-bit Windows VM (e.g. via Rehome)"]),
    "inproc.shell_extension": ("wont_work", "32-bit Explorer shell extension: 64-bit Explorer can't load it (still works in 32-bit apps' dialogs).", ["Vendor x64 version."]),
    "inproc.credential_provider": ("wont_work", "32-bit credential provider: LogonUI is 64-bit.", ["Vendor x64 version."]),
    "inproc.print_driver": ("wont_work", "32-bit printer driver: the spooler is 64-bit.", ["Install the x64 driver; x2x recreates the queue at first boot when one is available."]),
    "inproc.print_processor": ("wont_work", "32-bit print processor: the spooler is 64-bit.", ["Vendor x64 version."]),
    "inproc.print_monitor": ("wont_work", "32-bit port monitor: the spooler is 64-bit.", ["Vendor x64 version."]),
    "inproc.ime_tsf": ("wont_work", "32-bit IME / text service: not usable by 64-bit apps.", ["Vendor x64 version."]),
    "inproc.winsock_lsp": ("wont_work", "32-bit Winsock LSP/namespace provider: 64-bit processes need a 64-bit provider.", ["Vendor x64 version."]),
    "inproc.lsa_package": ("wont_work", "32-bit LSA authentication/notification package or password filter: lsass is 64-bit.", ["Vendor x64 version."]),
    "inproc.appinit_dll": ("migrates_with_caveats", "32-bit AppInit_DLLs entry: on x64 it loads only into 32-bit processes (and not at all with Secure Boot on).", []),
    "inproc.winlogon_notify": ("wont_work", "32-bit Winlogon notification package: winlogon is 64-bit.", ["Vendor x64 version."]),
    "inproc.bho": ("migrates_with_caveats", "32-bit browser helper object: only loads in 32-bit Internet Explorer.", []),
    "com.complus_catalog": ("needs_action", "COM+ application: the COM+ catalog can't cross architectures (KB 2481190); re-import it after conversion.", ["Export from Component Services before, import after."]),
    "task.custom": ("migrates", "Scheduled task; re-registered with rewritten paths at first boot.", []),
    "task.stored_credentials": ("migrates_with_caveats", "Scheduled task with stored credentials; carried with its credential vault (verify after conversion).", []),
    "run.entry": ("migrates", "Run/RunOnce entry; path rewritten.", []),
    "assoc.file_type": ("migrates", "File association; ProgID/command paths rewritten.", []),
    "font.user": ("migrates", "Installed font; copied and registered.", []),
    "printer.queue": ("migrates_with_caveats", "Printer queue; recreated at first boot with an x64 driver.", []),
    "odbc.dsn32": ("migrates", "32-bit ODBC DSN; stays in the 32-bit ODBC view (SysWOW64\\odbcad32.exe).", []),
    "env.var": ("migrates", "Environment variable; paths rewritten.", []),
    "netcfg.static": ("migrates", "Static network configuration; reapplied at first boot by MAC address.", []),
    "sxs.assembly": ("migrates_with_caveats", "Side-by-side (WinSxS) x86 assembly; reinstalled at first boot from its redistributable where possible.", []),
}
