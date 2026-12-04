# STATUS.md

_Updated at the end of every turn. Last update: 2026-12-04._

Branch: all work is on `claude/festive-cray-ns4pjm`, which is also the repo's
default branch (there's no `main` yet). Tests: `.venv/bin/python -m pytest -q`
(150 pass, 4 skipped: Windows-only and mkntfs-dependent).

**Not ready for any customer machine.** No conversion code exists yet (M3/M4). The
assessment is usable on test VMs once TR-005 confirms it on real 32-bit Windows.

## Done

**M0: scaffold and lab** (complete)
- CLAUDE.md, DESIGN.md, DECISIONS.md (D-001…D-010), LIMITATIONS.md, TEST-REQUESTS.md.
- CI: `ci` (Linux unit tests on every push) and `windows` (path-filtered, ~5 min).
- Fixture collector (`tools/collector`), Proxmox guide and scripts (`docs/PROXMOX.md`,
  `tools/proxmox`): VM creation, unattended install, fixture pull to the `fixtures`
  branch and reports to `test-results`. `x2x-tools-iso.sh` refreshes the tools inside a VM.
- Test corpus (`docs/CORPUS.md`, `tools/corpus`): a 32-bit installer and checker
  covering every mechanism x2x must carry (self-registering COM DLL, a real 32-bit
  service, task, ODBC, file association, env, printer, shortcuts, firewall, 8.3 paths,
  user hive), plus optional real apps.

**Hive engine** (complete, verified against Windows)
- Pure-Python regf reader/writer, Overlay/Graft/MemKey trees, transaction-log
  replay, hivex cross-check. Windows CI loads our hives and diffs every value.

**M1: assess** (complete; real-x86 run pending TR-005)
- Offline (mounted volume / WinPE) and live (`--live`, via `reg save`) assessment.
  Supported-matrix checks with reason codes, CPU (CPUID), disk/boot/BCD, storage
  driver, free space, target image (`--image`).
- Per-item inventory: apps, services, drivers, plugins, printers, tasks, startup
  entries, ODBC, environment, UWP, network, SxS, 16-bit programs.
- JSON schema `x2x.assessment` v1 (`x2x/schema/assessment-v1.schema.json`), text and HTML reports.
- Portable package for the source PC: `tools/package/build_portable.py --arch x86`
  (embeddable Python, pinned SHA-256), `assess-live.cmd`.

**M2: hive engine for conversion** (code complete on synthetic data; oracle check pending TR-002)
- `x2x/hive/wow64map.py`: WOW64 registry layout (shared and redirected keys, Classes).
- `x2x/core/rewrite.py`: path rewriter for drive/env/NT/`file:///`/8.3 forms.
  It matches against real names and never guesses `~N` (D-008).
- `x2x/plan/software.py` + `x2x/data/ownership-rules.json`: SOFTWARE build: baseline
  diff (or the x64 image as baseline), graft into WOW64 locations, merge without
  overwriting, allowlisted settings, full decision record (D-009).
- `x2x/plan/bootkey.py`: LSA boot-key transplant into every control set; logs fingerprints only (D-010).

**WinPE:** `tools/winpe/Build-X2XWinPE.ps1` (ADK; untested, TR-005).

## Verified on Windows (Windows CI, Server 2025 x64 runner)

- x2x-written hives load with identical content (RegLoadKey, multi-SD); app
  hives with one SD load with RegLoadAppKey; Windows-written hives read correctly.
- `assess --live` from 64-bit Python and from the portable x86 package (32-bit
  embeddable Python on WOW64) blocks the x64 runner with the right reasons.
- CPUID from 32-bit and 64-bit Python.
- Collector smoke test; all `.ps1` parse under PowerShell 5.1.
- Corpus install + test as a 32-bit installer on x64: 15/15 install steps and 15/15 checks pass
  (COM object created, service started/stopped, task ran, 8.3 path resolves, ODBC, printer).

## Untested (marked in code)

- Live assessment on a **real 32-bit Windows 10** (`x2x/backends/windows/live.py`): TR-005.
- WinPE build script and offline assessment from WinPE: TR-005.
- `SourceView.short_name` via GetShortPathNameW on Windows.
- Whether the WOW64 map, ownership rules and rewriter reproduce a native x64
  install: TR-002 (oracle diff).

## Next (no owner input needed)

1. M2 remaining: SYSTEM build (services with rewritten ImagePath, Environment merge,
   ComputerName/TimeZone/MountedDevices/firewall rules), user hives (NTUSER + UsrClass
   with the Classes WOW64 move), the SAM/SECURITY copy as plan operations, and an
   oracle-diff tool that compares our SOFTWARE build with the oracle's (ready for TR-002).
2. M3: file relocation planner (Program Files → (x86), System32 → SysWOW64 for x86 PE
   only, ProgramData, profiles, Fonts, Installer cache), `x2x plan` → plan.json, and
   `x2x plan --dry-run` output.
3. M4: offline stage executor (journal, undo), first-boot stage, verify, rollback, and
   the Proxmox runner `tools/proxmox/x2x-run-test.sh` (TR-003).

## Blocked on the owner

- **TR-002**: build the Proxmox lab and collect the four reference fixtures.
- **TR-005**: build the WinPE ISO with the ADK; first live and WinPE assessment
  on the golden x86 VM.
- Later decisions, nothing urgent: whether to create a `main` branch (today the work
  branch is the default), and the licence.
