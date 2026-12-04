# TEST-REQUESTS.md

Every request for a run on Windows, a VM or bare metal. One command or script
each, expected output, time estimate, and exactly what to send back.

| ID | Status | What | Needs |
|---|---|---|---|
| TR-001 | **active, self-served** | Windows CI on `windows-latest` | nothing from the owner |
| TR-002 | **open** | Build the Proxmox lab; collect `clean` and `corpus` fixtures on golden x86 + oracle x64 | Proxmox host, Win10 22H2 x86 + x64 ISOs, deploy key |
| TR-005 | **open** (do after TR-002 step 4) | Build the WinPE ISO; first assessment on a real 32-bit Windows 10 (live and from WinPE) | a Windows PC with the ADK + WinPE add-on |
| TR-003 | planned (not runnable yet) | First conversion of a golden-x86 clone, boot, corpus test | `x2x convert` (M3/M4) |
| TR-004 | planned (not runnable yet) | Scheduled tasks with stored credentials across conversion | TR-003 runner |

---

## TR-001: Windows CI (self-served)

`.github/workflows/windows.yml`, on pushes that touch Windows-facing paths or
by hand (Actions → windows → Run workflow). About 4–5 minutes per run. No owner
action needed. It proves, on real Windows (Server 2025 x64 runner):

- every `.ps1` parses under Windows PowerShell 5.1;
- the collector runs (small root, no VSS);
- hives written by x2x load in Windows with identical content (RegLoadKey,
  multi-descriptor), single-descriptor app hives load with RegLoadAppKey, and
  x2x reads hives Windows wrote (`tests/windows/`);
- `x2x assess --live` runs and correctly *blocks* the x64 runner, from 64-bit
  Python and from the portable x86 package (32-bit embeddable Python on WOW64);
- in-process CPUID works from 32-bit Python;
- the test corpus installs and passes its own checks as a 32-bit installer on
  x64 (the oracle's role).

Latest results: see STATUS.md.

## TR-002: Proxmox lab and reference fixtures

**What:** build the two reference VMs and collect four fixtures:
`golden-x86-19045-pro-{clean,corpus}` and `oracle-x64-19045-pro-{clean,corpus}`.
These are the baseline for the SOFTWARE build, the ground truth for the WOW64
map, and the source disk for every conversion test.

**How:** follow [docs/PROXMOX.md](docs/PROXMOX.md) §0–6 on the Proxmox host
(each step is one command), with the corpus from [docs/CORPUS.md](docs/CORPUS.md):

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Install-X2XCorpus.ps1 -IAcknowledgeThisIsATestVM -RealApps
```

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Test-X2XCorpus.ps1
```

**Expected:** each collector run ends with `done in 00:2x:xx; 0 error(s)`. The
corpus scripts print `0 failed step(s)` and `0 failed check(s)` on **both** VMs.
`x2x-pull-fixture.sh` prints `fixtures copied to ...` and pushes a commit to
the `fixtures` branch.

**Time:** ~30 min hands-on, 3–4 h wall clock (Windows install + updates
unattended).

**Send back:** nothing if the pushes worked: fixtures go to the `fixtures`
branch, and the corpus results (`corpus-install.json`, `corpus-test.json`) go to
`test-results`. I read them from there. If anything failed, send the console tail of the failing step. Also
say if your VMIDs, storage names or ISO names differ from the guide.

**What I do with them:** `tools/oracle/oracle_diff.py` runs x2x's SOFTWARE,
SYSTEM and user-hive builds on the golden fixtures and compares them, change by
change, with what the corpus installer really did on the x64 oracle. Any corpus
difference is a bug in the WOW64 map, the rules or the rewriter, and I fix it
before TR-003.

Only test VMs with the throwaway `x2xadmin` account. No customer data.

## TR-005: WinPE ISO + first assessment on real 32-bit Windows 10

**What:** (a) build the WinPE boot ISO with the ADK script; (b) run the
assessment *live* inside the golden x86 VM (first run on a real 32-bit OS);
(c) boot the same VM into the WinPE ISO and assess it *offline*. Both must
agree that the VM is convertible.

**(a) On a Windows 10/11 x64 PC with the ADK (Deployment Tools) and the WinPE add-on**,
elevated PowerShell in a checkout of the repo (~10–15 min):

```powershell
powershell -ExecutionPolicy Bypass -File tools\winpe\Build-X2XWinPE.ps1 -OutDir C:\x2x-build
```

Expected tail: `x2x 0.1.0.dev0 imports OK`, then `ISO: C:\x2x-build\x2x-winpe-amd64.iso (≈400 MB) sha256 …`.
Copy the ISO to the Proxmox host's `/var/lib/vz/template/iso/`.

**(b) On the Proxmox host**, build the portable x86 package and hand it plus fresh tools to VM 9101 (~1 min):

```bash
cd /root/x86-to-x64-converter && git pull && python3 tools/package/build_portable.py --arch x86 --out dist && tools/proxmox/x2x-tools-iso.sh --vmid 9101
```

Expected: `dist/x2x-portable-x86.zip  ~10 MB  sha256 …`, then `attached local:iso/x2x-tools.iso to VM 9101 as ide2`.

Start 9101 (from `clean`), log on as `x2xadmin`, elevated PowerShell (~2 min):

```powershell
robocopy D:\x2x C:\x2x-tools /e; Expand-Archive C:\x2x-tools\x2x-portable-x86.zip C:\x2x-portable -Force; C:\x2x-portable\x2x\x2x.cmd assess --live --json C:\x2x-fixtures\live-x86.json --html C:\x2x-fixtures\live-x86.html; "exit code $LASTEXITCODE"; shutdown /s /t 0
```

(Use the CD's letter if it isn't D:.) Expected: `VERDICT: OK` or
`OK_WITH_WARNINGS`, `exit code 0`, then the VM shuts down fully.

**(c) Boot 9101 from the WinPE ISO** (~3 min):

```bash
qm set 9101 --ide2 local:iso/x2x-winpe-amd64.iso,media=cdrom --boot 'order=ide2;sata0' && qm start 9101
```

In the WinPE console (`echo list vol | diskpart` if the letters below don't match:
`C:` = System Reserved, `D:` = Windows):

```bat
x2x assess --root D:\ --system-partition C:\ --json D:\x2x-fixtures\winpe.json --html D:\x2x-fixtures\winpe.html
echo exit code %errorlevel%
wpeutil shutdown
```

Expected: the same verdict as (b), `exit code 0`. Writing the report onto the
test VM's own disk is fine here: it's a test VM.

**(d) Collect and reset** (~2 min):

```bash
qm set 9101 --boot order=sata0 --ide2 none,media=cdrom && /root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9101 --dest /root/x2x-out/9101-tr005 --commit-repo /root/x86-to-x64-converter && qm rollback 9101 clean
```

Expected: the four files copied and pushed under `9101-tr005/` on the
`test-results` branch.

**Time:** ~30 min total including the ADK build.

**Send back:** nothing if the push worked. If (a) fails: the last ~30 lines of
its output. If (b) or (c) print a different verdict or a traceback: a photo or
copy of the console.

## TR-003 (planned): first conversion

Will be a single runner command on the Proxmox host
(`tools/proxmox/x2x-run-test.sh`, M4): linked clone of 9101@corpus → boot the
x2x WinPE ISO → `x2x convert --execute --backup-verified "linked clone of snapshot"`
→ reboot → first-boot stage → `Test-X2XCorpus.ps1` must pass → `x2x verify` →
`x2x rollback` on a second clone must restore it byte-identical. Not runnable
until `convert` exists. Listed so you can see what's coming.

## TR-004 (planned): scheduled tasks with stored credentials

Oracle check whether re-registering a task from rewritten XML at first boot
keeps a stored password (it shouldn't), versus carrying the TaskCache entries
plus the SYSTEM credential vault (DESIGN §7.3). Folded into the TR-003 runner
as an extra corpus item once it exists.
