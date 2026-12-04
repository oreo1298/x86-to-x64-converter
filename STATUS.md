# STATUS.md

_Updated at the end of every turn. Last update: 2026-12-04._

Branch: all work is on `claude/festive-cray-ns4pjm`, which is also the repo's
default branch (there's no `main` yet). Tests: `.venv/bin/python -m pytest -q`
(188 pass, 9 skipped: Windows-only and mkntfs-dependent).

**Not ready for any customer machine.** `x2x plan` decides everything a conversion
would do and prints it, but nothing executes a plan yet (M4). The assessment is
usable on test VMs once TR-005 confirms it on real 32-bit Windows.

## Done

**M0: scaffold and lab** (complete)
- CLAUDE.md, DESIGN.md, DECISIONS.md (D-001…D-015), LIMITATIONS.md, TEST-REQUESTS.md.
- CI: `ci` (Linux unit tests on every push) and `windows` (path-filtered, ~8 min).
- Fixture collector (`tools/collector`), Proxmox guide and scripts (`docs/PROXMOX.md`,
  `tools/proxmox`): VM creation, unattended install, fixture pull to the `fixtures`
  branch and reports to `test-results`. `x2x-tools-iso.sh` refreshes the tools inside a VM.
- Rehome as an alternative lab host (D-016): `tools/rehome/x2x-rehome.sh` (create, prep,
  checkpoint, revert, tools, winpe, pull) and `docs/TESTING-REHOME.md`. Tested against a fake
  Rehome whose calls go through Rehome 0.3.29's real argument parser; not yet run with KVM.
  Writing that test found a bug in `x2x-pull-fixture.sh` (fixed): a missing `plan.sha256` made
  every fixture pull fail after pushing the fixtures.
- Test corpus (`docs/CORPUS.md`, `tools/corpus`): a 32-bit installer and checker
  covering every mechanism x2x must carry (self-registering COM DLL, a real 32-bit
  service, task, ODBC, file association, env, printer, shortcuts, firewall, 8.3 paths,
  user hive), plus optional real apps.

**Hive engine** (complete, verified against Windows)
- Pure-Python regf reader/writer, Overlay/Graft/MemKey trees, transaction-log
  replay, hivex cross-check, structural diff (`x2x/hive/diff.py`). Windows CI loads
  our hives and diffs every value.

**M1: assess** (complete; real-x86 run pending TR-005)
- Offline (mounted volume / WinPE) and live (`--live`, via `reg save`) assessment.
  Supported-matrix checks with reason codes, CPU (CPUID), disk/boot/BCD, storage
  driver, free space, target image (`--image`; without `--index` it now picks the
  amd64 image of the source's edition, as consumer ISOs put Home first).
- Per-item inventory: apps, services, drivers, plugins (incl. BootExecute, AppCertDlls),
  printers, tasks, startup entries, ODBC, environment, UWP, network, SxS, 16-bit programs.
- JSON schema `x2x.assessment` v1 (`x2x/schema/assessment-v1.schema.json`), text and HTML reports.
- Portable package for the source PC: `tools/package/build_portable.py --arch x86`.

**M2: registry builds** (complete on synthetic data; oracle check pending TR-002)
- `x2x/hive/wow64map.py`: WOW64 registry layout. `x2x/core/rewrite.py`: path rewriter (D-008).
- `x2x/plan/software.py`: SOFTWARE build (D-009). `x2x/plan/system.py`: SYSTEM build:
  three-way merge, identity, services, event log, environment, firewall, shares,
  plugins reported, locale at first boot, MountedDevices, setup state for the D-011
  launcher (D-012). `x2x/plan/userhive.py`: NTUSER/UsrClass rewrite with the Classes
  WOW64 move. `x2x/plan/bootkey.py`: boot key into every control set (D-010).
- `tools/oracle/oracle_diff.py`: compares x2x's builds with what the corpus installer
  really did on the x64 oracle, change by change (ready for TR-002 fixtures).

**M3: plan and dry run** (complete on synthetic data + real WIMs made with wimlib)
- `x2x/data/file-rules.json` + `x2x/plan/files.py`: file planner (relocate/merge/
  replace/never, rename vs copy, presence-based ownership; D-014). Image listing via
  `x2x/core/wimtool.py` (wimlib-imagex; WIM and ESD).
- `x2x/plan/plan.py`: `plan.json` (schema `x2x.plan` v1): ordered ops in ten phases,
  each with an undo record; hives built at plan time and pinned by SHA-256 (D-013);
  canonical JSON + `plan.sha256`. DESIGN §3.1.
- `x2x plan --root D:\ --image E:\sources\install.esd [--baseline F] [--out DIR] [--dry-run]`.

**M4: offline stage** (in progress)
- Done: executor core `x2x/stage/` (D-015): fsynced journal, create-only volumes
  (LocalVolume, in-memory VirtualVolume), per-op preconditions, verified copies and
  writes, hive hashes checked against the plan, resume (an op that was in flight is
  undone, then redone), rollback. `x2x plan` replays every plan in memory and
  reports one that doesn't run cleanly. Tested on a real directory tree with wimlib
  applying a real WIM: a convert followed by a rollback restores every original byte.
- Done: `x2x convert --plan DIR ...` re-plans and refuses unless the result is byte-identical
  to the reviewed plan. It's a dry run unless `--execute --backup-verified "..."`, and
  `--execute` is **refused until the first-boot payload exists**. `x2x rollback --root D:\`
  lists what the journal says to undo, and executes with `--execute --backup-verified`
  (WinPE backend). WinPE volume backend `x2x/backends/windows/volume.py` (8.3 names via
  FindFirstFileW/SetFileShortNameW), with Windows CI tests.
- Not yet: first-boot payload (`firstboot/`), wiring `convert --execute` to the WinPE
  backend, verify, finalize, Proxmox runner.

**WinPE:** `tools/winpe/Build-X2XWinPE.ps1` (ADK; untested, TR-005).

## Verified on Windows (Windows CI, Server 2025 x64 runner)

- x2x-written hives load with identical content (RegLoadKey, multi-SD); app
  hives with one SD load with RegLoadAppKey; Windows-written hives read correctly.
- `assess --live` from 64-bit Python and from the portable x86 package (32-bit
  embeddable Python on WOW64) blocks the x64 runner with the right reasons.
- CPUID from 32-bit and 64-bit Python.
- Collector smoke test; all `.ps1` parse under PowerShell 5.1.
- Corpus install + test as a 32-bit installer on x64: 15/15 install steps and 15/15 checks pass.
- SOFTWARE/SYSTEM builds on the runner's **real** hives (`tests/windows/plan_smoke.py`):
  SOFTWARE 189 MiB built in 98 s and written in 23 s; SYSTEM 18.7 MiB in 0.1 s + 2 s.
  Windows loads both (RegLoadKey: the kernel's full hive check) and agrees with x2x's
  reader on every key the build touched (58 + 25, 0 mismatches). This run found a quadratic
  slowdown on keys with many values (fixed: `tests/unit/test_build_scale.py`).
- WinPE volume backend on real NTFS: 8.3 names set after a rename, taken names refused,
  read-only files and junctions removed (the junction's target untouched). Unlike ntfs-3g
  (D-005), a rename on Windows NTFS keeps the entry's 8.3 name; the executor sets it either way.

## Untested (marked in code)

- Live assessment on a **real 32-bit Windows 10** (`x2x/backends/windows/live.py`): TR-005.
- WinPE build script, offline assessment and `x2x plan` from WinPE: TR-005.
- The executor on real NTFS end to end (WinPE and ntfs-3g): image apply, copies keeping
  attributes/ADS, boot file swap. The volume primitives are verified on Windows CI; the
  full convert/rollback is tested only on a Linux directory tree so far. TR-003.
- `SourceView.short_name` via GetShortPathNameW on Windows.
- The Rehome lab (`tools/rehome/x2x-rehome.sh`) against a real Rehome with KVM: TR-002 on Rehome.
- Whether the WOW64 map, ownership rules and rewriter reproduce a native x64
  install: TR-002 (oracle diff).
- D-011 (the image's specialize/OOBE replaced by our launcher): whether the x64
  image boots to our first-boot stage at all. TR-003.
- Boot ops: `bootmgr` replacement from `Windows\Boot\PCAT` and the BCD check
  (plan ops marked `untested`). TR-003.

## Next (no owner input needed)

1. M4 first-boot payload (PowerShell 5.1 as SYSTEM): locale, network by MAC, printers,
   tasks, product key, app launch + screenshot, verify report, then clear the setup state.
2. Wire `convert --execute` to the WinPE backend (WindowsVolume + wimlib directory-mode
   apply), once the payload exists.
3. `x2x verify` and `x2x finalize`.
4. Proxmox runner `tools/proxmox/x2x-run-test.sh` (TR-003): linked clone → WinPE →
   convert → first boot → corpus test → rollback check.

## Blocked on the owner

- **Decision before TR-002:** the repo is now **public**. Fixtures pushed to the `fixtures`
  branch (test-VM hives, SAM/SECURITY included, throwaway accounts only) would be public.
  Nothing has been pushed there yet. Make the repo private again, or say public is fine,
  or name a separate private repo for fixtures.
- **TR-002**: build the lab (Proxmox: docs/TESTING.md; or Rehome: docs/TESTING-REHOME.md)
  and collect the four reference fixtures.
- **TR-005**: build the WinPE ISO with the ADK. Then the first live and WinPE assessment
  on the golden x86 VM, and an `x2x plan --dry-run` against the real Win10 x64 ISO.
- Later decisions, nothing urgent: whether to create a `main` branch (today the work
  branch is the default), and the licence.
