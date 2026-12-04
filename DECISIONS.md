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
