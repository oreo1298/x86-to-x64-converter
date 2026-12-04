# DECISIONS.md

Append-only log of non-obvious calls. Format: ID, date, decision, why,
evidence, what would change it.

---

## D-001 (2026-12-04): Python 3.11+, stdlib-only core

**Decision.** The converter (`x2x/`) is Python ≥ 3.11 with **no third-party
runtime dependencies**. Test-only dependencies: pytest, python-hivex
(cross-check only), and the wimlib/ntfs-3g/mkntfs CLI tools.

**Why.** It must run in three places: WinPE x64 (Python embeddable zip, no pip),
live on 32-bit Windows 10 for the customer-facing assessment (x86 embeddable
zip), and Arch Linux (system python). Stdlib-only means "unzip and run" on
Windows and "pacman -S python" on Arch. The heavy lifting (WIM apply, NTFS
metadata) is done by wimlib/ntfs-3g as external tools anyway.

**Would change if:** embeddable Python proves unworkable in WinPE (then: freeze
with PyInstaller on a GitHub Windows runner; the code doesn't change).

## D-002 (2026-12-04): Own pure-Python regf (hive) reader + writer

**Decision.** Write a pure-Python registry hive library (`x2x/hive/regf.py`):
reader (all cell types, class names, security descriptors, big data),
transaction-log replay (LOG1/LOG2), and a writer that serializes a complete,
compact hive from an in-memory tree. libhivex is used **only in tests** as an
independent implementation to cross-check our output, and Windows CI loads our
hives with `RegLoadAppKey`/`reg load` as the ground-truth validator.

**Why.**
1. The LSA boot key lives in the *class names* of
   `SYSTEM\ControlSet00x\Control\Lsa\{JD,Skew1,GBG,Data}`. hivex has no API to
   set (or even read) key class names, so it can't do the SAM/SECURITY transplant
   the brief requires (and re-encrypting every SAM hash and LSA secret to the
   target's boot key instead would be far riskier).
2. hivex doesn't replay transaction logs. The brief says "replay or refuse";
   replaying needs our own code either way.
3. hivex isn't available in WinPE; a pure-Python engine is the *same* code on
   both runtimes, which makes the hive transforms platform-neutral and fully
   testable in this container. The "hive I/O backend" shrinks to file access.
4. Writing a fresh, compact hive (as `RegSaveKey` does) is simpler to get right
   than in-place mutation, and it's deterministic (diffable output).

**Risk.** A writer bug can make a hive unbootable. Mitigations: round-trip
tests on every fixture hive, hivex cross-reads, Windows CI loads every
generated hive, the VM suite boots every converted install, and the original
hives are never modified (rollback doesn't depend on the writer).

## D-003 (2026-12-04): Lay down x64 by applying the WIM into the volume root, after moving conflicting top-level entries into a preservation container

**Decision.** Offline stage order: (1) rename every top-level entry that the
x64 image also contains (`Windows`, `Program Files`, `Program Files (x86)` if
present, `ProgramData`, `Users`, `PerfLogs`, …) into `\$X2X\preserved\`;
(2) apply the x64 image to the volume root; (3) move user profiles back into
`\Users` and transplant state.

**Evidence (verified in this container, 2026-12-04):** `wimlib-imagex apply x.wim 1 vol.img`
in NTFS-3G mode onto a volume that already contains `\Program Files` fails with
`[ERROR] Error creating "/Program Files" in NTFS volume: File exists` (exit 46).
After moving the conflicting entries into `\$X2X\`, the same apply succeeds and
leaves the other root entries untouched. NTFS-3G mode can't extract into a
subdirectory, so "apply to a staging folder then rename" isn't available on
Linux; this order works identically on both runtimes.

## D-004 (2026-12-04): wimlib on both runtimes

**Decision.** Use wimlib (`wimlib-imagex`) for image apply in WinPE as well as
on Linux, rather than DISM in WinPE.

**Why.** Same input, same tool, same semantics (including the "File exists"
behavior above), and wimlib handles install.esd (solid LZMS) on both. DISM
stays available in WinPE as a manual fallback.

## D-005 (2026-12-04): Linux filesystem backend = ntfs-3g FUSE mount + explicit 8.3 handling

**Decision.** The Linux offline stage mounts the target with ntfs-3g
(`streams_interface=windows`) for renames and file edits, and unmounts it for
the wimlib NTFS-3G apply step. Short (8.3) names are read and written through
the `system.ntfs_dos_name` xattr.

**Evidence (verified here):** ntfs-3g renames keep the MFT record (so ACLs, ADS,
hard links and reparse data survive) but **drop the DOS name**:
`setxattr(PROGRA~1 / MICROS~1)` then `rename()` leaves the moved directory with
no DOS name (ENODATA). ntfs-3g also never generates DOS names on create. So
the backend records every moved item's DOS name before the rename and sets one
again afterwards (the original one when it's unique in the new parent,
otherwise the next free `~N`, the same way NTFS does). Registry/shortcut
rewriting then uses the *actual* short names on the target.

## D-006 (2026-12-04): Preservation container is `\$X2X`, not `Windows.old`

**Decision.** Old OS state goes to `C:\$X2X\preserved\…`; tool state (plan,
journal, reports, boot-file backups) to `C:\$X2X\state\`.

**Why.** Disk Cleanup, Storage Sense and feature updates treat `Windows.old`
as theirs and delete it, which would destroy rollback data behind our back.

## D-007 (2026-12-04): Language for the Windows-side helpers

**Decision.** The first-boot stage and the fixture collector are PowerShell
5.1 scripts (inbox on every Win10 SKU, including LTSB 2016), plus the same
Python package for verification logic where needed.

**Why.** First-boot steps are mostly calls to inbox tools (pnputil, regsvr32,
msiexec, slmgr, reagentc, netsh); PowerShell is the natural glue and needs
nothing installed. The collector has to run on clean VMs with nothing installed.

## D-008 (2026-12-04): Path rewriting matches real names and never guesses

**Decision.** The rewriter (`x2x/core/rewrite.py`) walks each path component
against the names that exist on the source volume (long and 8.3, from the
mounted volume), plus names the relocation map implies. It rewrites in the form
the value was written in (env variable, `\??\`, `/`, 8.3, `file:///`). 8.3 forms
are re-shortened with the target's real short names (WIM metadata, plus the
source short names the plan re-sets on relocated entries, D-005). It never
guesses a `~N` name. When it can't tell where an unquoted name with spaces ends
(no listing), it leaves the value alone and reports it. `%ProgramFiles%` and
`%CommonProgramFiles%` become the explicit `(x86)` variables, which mean the
same thing to 32-bit and 64-bit readers on x64.

**Why.** A wrong rewrite breaks an app silently; a skipped one is reported and
can be fixed by hand. `%ProgramFiles%` means different folders to 32- and
64-bit processes on x64 (SCM and Explorer are 64-bit), so only the explicit
variable is safe in both.

**Would change it.** Oracle fixtures (TR-002) showing a form we don't handle.

## D-009 (2026-12-04): SOFTWARE build: "where the 32-bit installer would have written it on x64"

**Decision.** Third-party keys and values go where the same 32-bit installer
would have put them on a native x64 install (WOW64 map, §6.1). Windows-owned
data stays the x64 image's, except allowlisted settings
(`x2x/data/ownership-rules.json`). Settings go to the native key; where 32-bit
programs read them on x86 (MachineGuid, RegisteredOwner, OEMInformation), they
also go to the WOW64 view. New keys whose WOW64 location already exists in the
image are merged without overwriting anything. New keys that the image has
natively are treated as Windows' (cumulative-update drift) and skipped. If no
clean x86 baseline of the same build exists, the x64 image serves as the
baseline. That mode is less precise, and the plan records which mode it used.

**Why.** Reproducing the native-install layout is the only target we can
verify (oracle VM, TR-002), and it is what apps' own repair/uninstall expect.
MachineGuid in WOW6432Node isn't native layout, but 32-bit licence managers that
read it on x86 would otherwise lose the machine identity. An extra value there
harms nothing.

**Would change it.** Oracle diffs that disagree with the map or rules.

## D-010 (2026-12-04): Boot key goes into every control set; only fingerprints are logged

**Decision.** The four Lsa class names are copied byte-for-byte from the x86
SYSTEM's current control set into every control set of the new SYSTEM that has
`Control\Lsa`. The source must be consistent across its control sets, or we
refuse. Plans and journals record SHA-256-based fingerprints, never the key.

**Why.** Windows can boot from LastKnownGood or another set, and SAM/SECURITY
are only readable under the matching key. The key decrypts every local
password hash, so it must not reach logs.

## D-011 (2026-12-04): The x64 image's specialize/OOBE pass never runs; our first-boot stage replaces it

**Decision.** An x64 `install.wim` image is generalized: on first boot it runs
specialize (`oobe\windeploy.exe` from `SYSTEM\Setup\CmdLine`) and then OOBE. x2x
doesn't let that happen. The SYSTEM build replaces the launcher in `SYSTEM\Setup`
with ours (`CmdLine` = the first-boot stage, `SetupType=2`,
`SystemSetupInProgress=1`, `OOBEInProgress=0`, `SetupPhase=0`) and records the
image's original values in the plan. The first-boot stage clears them as its
first step (DESIGN §11), and as its last step it marks the image state complete
(`SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State\ImageState` and
`%windir%\Setup\State\State.ini` = `IMAGE_STATE_COMPLETE`). The offline stage
already writes the same into SOFTWARE and State.ini, so a launcher that fails
early can't drop the machine into OOBE.

**Why.** Specialize gives a generalized image a new machine SID and OOBE creates
a new user. Both are wrong here. The transplanted SAM and SECURITY carry the
machine's SID, accounts and secrets, and every profile, ACL and DPAPI blob
depends on them. What specialize would do for a new PC (computer name, time
zone, keys, domain join) is already in the carried state. What's left is device
installation and WinRE, which the first-boot stage does explicitly.

**Risk.** Some Windows component may assume specialize has run. This is the
biggest unknown in the boot path, and TR-003 tests it first. **Would change it:**
TR-003 boots that loop back into OOBE or miss device setup. Fallback: let
specialize run with an unattend.xml and transplant SAM/SECURITY afterwards, from
the first-boot stage, which takes an extra reboot.

## D-012 (2026-12-04): SYSTEM is a three-way merge; MountedDevices comes from the source

**Decision.** SYSTEM starts from the x64 image. Machine identity (computer name,
DNS host name and suffix, time zone) always comes from the source. Allowlisted
settings (`ownership-rules.json` "system") come from the source when the user
changed them. Everything else that the user or their apps added is decided by a
three-way merge of source, x86 baseline and x64 target:
- added by the user (not in the baseline): carried;
- a Windows value the user changed and x64 ships with the same default: carried;
- changed by both: x64 stands, reported as a conflict.

This covers event-log sources, environment variables, firewall rules and shares.
PATH-like lists are merged item by item (the target's items, then the source's
extra items, rewritten). The value type is kept, so PATH stays REG_EXPAND_SZ.
Third-party user-mode services are carried with rewritten paths, minus their
volatile `Enum` subkey; drivers and svchost DLLs are reported, not carried.
`MountedDevices` is taken from the source: x64 Windows boots on the same disks,
so the source's letters are right, including C:.

**Why.** Copying the x86 SYSTEM, or any unlisted part of it, carries x86
hardware and driver state that can stop the machine booting. Settings the user
never changed must take the x64 defaults, which can legitimately differ. Without
a baseline there's no telling a user's change from an x86/x64 difference, so that
mode keeps x64 values and lists them.

**Would change it.** Oracle diffs (TR-002) or TR-003 boots that show something
else in SYSTEM needs carrying.

## D-013 (2026-12-04): Hives are built at plan time and pinned by SHA-256

**Decision.** `x2x plan` builds every hive that will be written (SOFTWARE, SYSTEM, each
user's NTUSER.DAT/UsrClass.dat) and records each one's SHA-256 and size in `plan.json`.
`convert` rebuilds them from the same inputs and refuses if a hash differs. The built
hives are only written to disk with `--keep-hives` (inspection) and, at convert time,
into `$X2X\state\hives-built\` before they go into place.

**Why.** The plan is what the owner reviews. If the hive contents were decided at convert
time, the reviewed plan wouldn't say what actually gets written. Hashing makes "the
machine or the image changed since planning" detectable instead of silent, and the builds
are deterministic (fixed timestamps, sorted output), so the same inputs give the same
bytes. It also moves every failure the builds can have (unreadable hive, unexpected
structure) to plan time, before anything is touched.

**Cost.** Planning takes longer: about 25 s per 57 MiB SOFTWARE in the container, and
about 0.5 GiB RSS. That's acceptable in WinPE.

**Would change it.** If plan-to-convert drift turns out to be common (the user keeps
using the machine between planning and converting), `convert` could re-plan and show the
diff instead of refusing.

## D-014 (2026-12-04): File placement is rule-driven, and "Windows'" is decided by presence

**Decision.** `x2x/data/file-rules.json` lists four rule kinds:
- `relocate`: to the x64 location;
- `merge`: same path;
- `replace`: the source's entry wins, and the image's is set aside;
- `never`: stays in `preserved`.

Each carry is either `rename` (a same-volume move out of `$X2X\preserved`) or `copy`.
Everything carried out of `Windows\` is a copy, so `preserved\Windows` stays a complete,
untouched x86 Windows until `finalize`.

An entry is Windows' (left in place) if any of these holds:
- the x86 baseline has it at the source path;
- the image has it at the destination;
- for relocations, the image has it at the source path.

Presence is by path, without hashes.

**Why.** Rules in data are reviewable and testable, and they diff when they change; the
planner applies them mechanically and lists every decision. Hash or version comparison
would need hashes of a clean x86 install for every build/UBR, which we don't have. A
path-only test fails safe: whatever is unclear stays in `preserved`, and nothing is
deleted. Copying out of `Windows\` keeps rollback a set of renames, and keeps the old
Windows bootable in principle.

**Cost.** A third-party update to an inbox file (an app that replaced a System32 DLL with
its own version) is not carried, and the app gets the x64 image's 32-bit copy. This is
listed in LIMITATIONS.md.

**Would change it.** TR-002/TR-003 corpus failures traced to such files. Then we'd add a
version check against the image's copy, using the PE version resource that x2x already
parses.

## D-015 (2026-12-04): Executor rules: create-only, verified, journaled, and replayed in memory first

**Decision.** The offline stage (`x2x/stage/`) runs a plan's ops in order.
- **Preconditions.** Every op checks its precondition before touching anything: a
  rename's or copy's target must not exist, its source must. Then it journals
  `begin`, acts, verifies the result and journals `done`. The journal is one JSON line
  per event, fsynced.
- **Verification.** Copies are compared by SHA-256 digest (of the file, or of the
  whole tree); written files and hives are read back and hashed. Hive bytes must
  match the plan's hashes before the first op runs (D-013).
- **Never overwrite.** Volumes are create-only. The only removals are of things an op
  created, plus `pagefile.sys`/`hiberfil.sys`/`swapfile.sys`. The volume layer refuses
  the root and `$X2X\preserved` whatever the caller asks.
- **Boot files.** `bootmgr` on the system partition is renamed to `bootmgr.x2x-x86`
  and the x64 image's copy is put next to it. A second copy is kept in
  `$X2X\state\boot-backup`.
- **Resume.** An op that was in flight when a run stopped is undone, then redone.
  Each undo is written to be safe in any partial state: rename back only if the
  target exists and the source doesn't, remove only what the op created, and remove
  only the image's listed top-level entries.
- **Rollback.** The undo records of every applied op are replayed in reverse.
  Rollback stops at the first failure, because earlier undos depend on later ones.
  It restores each renamed entry's original 8.3 name from the `begin` record. The
  journal and `$X2X\state` stay as the record.
- **ACLs on copies.** Copies get the destination's inherited ACLs, not the
  source's: everything copied goes under `Windows\` into folders whose inherited
  ACLs are the image's own.
- **Replay first.** `x2x plan` replays every plan on an in-memory copy of the
  volume (VirtualVolume over the source listing, the image listing attached at
  apply time). A plan that doesn't run cleanly is reported and gets exit code 1.

**Why.** Each failure mode of an in-place OS swap (power loss, a full disk, an
unexpected file, a bug) has to leave a state that can be resumed or rolled back
without guessing. Precondition, journal, verify and undo per op give that. The
in-memory replay catches plan-level mistakes (a name collision, a missing parent, an
8.3 name already taken) before any disk is touched.

**Cost.**
- Rollback doesn't restore pagefile/hiberfil/swapfile. Windows re-creates them at
  boot. They hold no user data, and assess refuses hibernated volumes.
- Copies are read twice to verify them.

**Tested.** On a real directory tree with wimlib applying a real WIM: a convert
followed by a rollback restores every original byte, and a convert interrupted
inside a copy resumes cleanly. The NTFS paths (ntfs-3g on Linux, WinPE) are TR-003.

## D-016 (2026-12-04): The lab can run on Rehome as well as Proxmox

**Decision.** The owner's own Rehome (QEMU/KVM manager, `oreo1298/Disk-to-VM-Manager`)
is a second lab host for TR-002/TR-005 and, later, TR-003. `tools/rehome/x2x-rehome.sh`
wraps Rehome's CLI: one command per host step of the Proxmox guide
(docs/TESTING-REHOME.md).
- **Same answer file, not Rehome's.** Rehome's automatic installation writes its own
  answer file. Ours sets the throwaway account, computer name, MBR layout and tools copy
  that the fixtures and docs rely on, so it goes in as an extra CD (Setup reads
  `autounattend.xml` from any removable drive).
- **Same hardware where it matters.** SeaBIOS + MBR (Rehome's default for Windows 10 is
  UEFI), SATA/AHCI disk, e1000 NIC (Rehome's default is e1000e), no TPM. Q35 instead of
  i440fx: both give storahci an AHCI controller. Rehome's guest-tools / virtio switch and
  its `patch` fixes must never touch these VMs.
- **Both reference VMs in one lab.** The oracle diff needs the golden and oracle VMs on
  identical virtual hardware.
- **Checkpoints offline only.** The script refuses unless the VM is stopped (not saved),
  so a checkpoint is the disks' internal qcow2 snapshot with no RAM, like `qm snapshot`.
- **Revert also resets media.** Rehome's checkpoint revert restores disks only; `qm
  rollback` also restores CDs and boot order. `revert` puts the CDs back to one empty
  `cd0` and boots `disk0`.
- **Root only for the mount.** `pull` runs `x2x-pull-fixture.sh --image` under sudo
  (qemu-nbd read-only + ntfs-3g), chowns the result, then `--commit-only` as the user,
  so git never writes root-owned files into the user's checkout.

**Why.** The owner asked to use Rehome instead of Proxmox. Everything the lab needs maps
onto Rehome's CLI (create with extra CDs, firmware/bus/NIC choice, checkpoints, disk
paths, CD swap, boot order, start, console, `--json` output), and QEMU underneath is the
same.

**Cost / risk.** Rehome is at 0.3.x and untested with real Windows, so a lab failure may
be Rehome's rather than x2x's. The Proxmox path stays as the fallback. Rehome's clones
are full copies, so the TR-003 runner on Rehome will revert to `corpus` instead of
making linked clones.

**Tested.** `tests/unit/test_rehome_lab.py` runs every subcommand against a fake Rehome
that keeps VM state. With `REHOME_SRC` set, each call also goes through Rehome 0.3.29's
own argument parser. The test also commits a pull to a local bare repo. Not tested
against a running Rehome with KVM.
