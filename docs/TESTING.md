# Testing x2x: step by step

Two jobs need you. Do them in order:

| Part | What | Hands-on | Wall clock | Test request |
|---|---|---|---|---|
| **A** | Build the Proxmox lab: two reference VMs, four fixtures | ~30 min | 3–4 h (installs and updates run by themselves) | TR-002 |
| **B** | Build the WinPE ISO, then the first assessment and plan on a real 32-bit Windows | ~30 min | ~40 min | TR-005 |

**Using Rehome instead of Proxmox?** Follow [TESTING-REHOME.md](TESTING-REHOME.md): the same
steps, with one `x2x-rehome.sh` command per host step. Build both VMs in the same lab.

Nothing here touches a real customer machine. Everything runs on throwaway VMs with the
account `x2xadmin` / `x2x-Throwaway-1!`. Results push to the repo by themselves, so
you only send something back if a step fails.

What you need:
- a Proxmox host with internet access;
- the Win10 22H2 **x86** and **x64** ISOs (English (US), from Microsoft's download page);
- `virtio-win.iso`;
- for part B, a Windows 10/11 x64 PC where you can install the Windows ADK.

Run every Proxmox command as root. Run every Windows command in an **elevated**
PowerShell or Command Prompt.

---

## Part A: the Proxmox lab (TR-002)

### A1. Prepare the host (5 min, once)

```bash
apt update && apt install -y git ntfs-3g genisoimage qemu-utils
```

```bash
ssh-keygen -t ed25519 -N '' -f /root/.ssh/x2x_deploy -C x2x-proxmox
```

```bash
cat /root/.ssh/x2x_deploy.pub
```

On GitHub: repo → **Settings → Deploy keys → Add deploy key**. Paste the line that was
printed, tick **Allow write access**, save. Then:

```bash
GIT_SSH_COMMAND="ssh -i /root/.ssh/x2x_deploy -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" git clone git@github.com:oreo1298/x86-to-x64-converter.git /root/x86-to-x64-converter
```

```bash
git -C /root/x86-to-x64-converter config core.sshCommand "ssh -i /root/.ssh/x2x_deploy -o IdentitiesOnly=yes"
```

✅ You should have a folder `/root/x86-to-x64-converter`. If you cloned it earlier, update it:

```bash
git -C /root/x86-to-x64-converter pull
```

### A2. Upload the ISOs (once)

Put these in `/var/lib/vz/template/iso/`, using Proxmox web UI → `local` → ISO Images → Upload:
- `Win10_22H2_English_x32v1.iso` (x86);
- `Win10_22H2_English_x64v1.iso` (x64);
- `virtio-win.iso` (stable, from
  <https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/>).

If your file names differ, use your names in the next step.

### A3. Create both VMs (2 min, then ~20 min unattended install each)

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-vm-create.sh --vmid 9101 --arch x86 --role golden --iso local:iso/Win10_22H2_English_x32v1.iso --virtio local:iso/virtio-win.iso
```

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-vm-create.sh --vmid 9102 --arch x64 --role oracle --iso local:iso/Win10_22H2_English_x64v1.iso --virtio local:iso/virtio-win.iso
```

Add `--storage <name>` / `--bridge <name>` if yours aren't `local-lvm` / `vmbr0`.
Both VMs install by themselves, and both installs can run at the same time. If setup
stops at an edition picker, choose **Windows 10 Pro** and it carries on.

✅ Each VM ends at the desktop, logged on as `x2xadmin`.

### A4. Fully update both VMs (1–2 h, mostly waiting)

In **each** VM: Settings → Windows Update → install everything → reboot → repeat until
"You're up to date". Skip optional feature updates. Then check that both show the
**same** number:

```bat
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v UBR
```

Then, in each VM:

```bat
powercfg /a
```

(It should say hibernation is not available or turned off.)

```bat
shutdown /s /t 0
```

### A5. Take the `clean` snapshot (1 min)

On the host, for 9101 and then the same for 9102:

```bash
qm set 9101 --ide2 none,media=cdrom --delete ide0,ide3
```

```bash
qm snapshot 9101 clean --description "22H2 x86 Pro fully updated, no apps"
```

```bash
qm set 9102 --ide2 none,media=cdrom --delete ide0,ide3
```

```bash
qm snapshot 9102 clean --description "22H2 x64 Pro fully updated, no apps"
```

### A6. Collect the `clean` fixtures (20–40 min per VM)

**VM 9101:** start it, log on, elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label golden-x86-19045-pro-clean -IAcknowledgeThisIsATestVM
```

✅ It ends with `done in 00:2x:xx; 0 error(s)`. A few dozen *manifest* errors (access
denied) are normal; lines starting with `error:` are not.

```powershell
shutdown /s /t 0
```

On the host:

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9101 --dest /root/x2x-out/9101-clean --commit-repo /root/x86-to-x64-converter
```

✅ It prints `fixtures copied to ...` and pushes.

```bash
qm rollback 9101 clean
```

**VM 9102:** the same, with label `oracle-x64-19045-pro-clean`:

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label oracle-x64-19045-pro-clean -IAcknowledgeThisIsATestVM
```

```powershell
shutdown /s /t 0
```

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9102 --dest /root/x2x-out/9102-clean --commit-repo /root/x86-to-x64-converter
```

```bash
qm rollback 9102 clean
```

### A7. Install the test corpus and take the `corpus` snapshot (~15 min per VM)

In **each** VM (it's back at `clean`): start it, log on, elevated PowerShell. The VM
needs internet for `-RealApps`.

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Install-X2XCorpus.ps1 -IAcknowledgeThisIsATestVM -RealApps
```

✅ `wrote C:\x2x-fixtures\corpus-install.json; 0 failed step(s)`

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\corpus\Test-X2XCorpus.ps1
```

✅ `wrote C:\x2x-fixtures\corpus-test.json; 0 failed check(s)`

```powershell
shutdown /s /t 0
```

On the host:

```bash
qm snapshot 9101 corpus --description "clean + x2x test corpus"
```

```bash
qm snapshot 9102 corpus --description "clean + x2x test corpus"
```

Install the real apps on both VMs on the same day, so both get the same versions.

### A8. Collect the `corpus` fixtures (20–40 min per VM)

Exactly like A6, with the `corpus` labels, and roll back to `corpus` at the end.

**VM 9101:**

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label golden-x86-19045-pro-corpus -IAcknowledgeThisIsATestVM
```

```powershell
shutdown /s /t 0
```

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9101 --dest /root/x2x-out/9101-corpus --commit-repo /root/x86-to-x64-converter
```

```bash
qm rollback 9101 corpus
```

**VM 9102:**

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label oracle-x64-19045-pro-corpus -IAcknowledgeThisIsATestVM
```

```powershell
shutdown /s /t 0
```

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9102 --dest /root/x2x-out/9102-corpus --commit-repo /root/x86-to-x64-converter
```

```bash
qm rollback 9102 corpus
```

### A9. Check Part A worked

```bash
git -C /root/x86-to-x64-converter ls-remote origin fixtures test-results
```

✅ Two lines, one for each branch. Part A is done. Keep both snapshots (`clean`, `corpus`)
on both VMs: everything later starts from them.

---

## Part B: WinPE ISO and the first real assessment and plan (TR-005)

Do this after Part A. It reads VM 9101 and writes only reports into `C:\x2x-fixtures` on
that test VM. At the end the VM is rolled back.

### B1. Build the WinPE ISO on a Windows PC (~15 min)

1. Install the **Windows ADK** (the *Deployment Tools* feature is enough) and its matching
   **Windows PE add-on**, both from Microsoft's "Download and install the Windows ADK" page.
2. Get the repo onto the PC: on GitHub, **Code → Download ZIP** (while logged in), and
   extract it to `C:\x2x-src`. Or `git clone` it there.
3. Elevated PowerShell:

```powershell
cd C:\x2x-src
```

```powershell
powershell -ExecutionPolicy Bypass -File tools\winpe\Build-X2XWinPE.ps1 -OutDir C:\x2x-build
```

✅ The output ends with `x2x 0.1.0.dev0 imports OK`, then
`ISO: C:\x2x-build\x2x-winpe-amd64.iso (≈400 MB) sha256 …`.

4. Upload `C:\x2x-build\x2x-winpe-amd64.iso` to Proxmox (web UI → `local` → ISO Images → Upload).

### B2. Assess VM 9101 from inside Windows (~5 min)

On the host:

```bash
cd /root/x86-to-x64-converter && git pull && python3 tools/package/build_portable.py --arch x86 --out dist && tools/proxmox/x2x-tools-iso.sh --vmid 9101
```

✅ `dist/x2x-portable-x86.zip ~10 MB sha256 …`, then `attached local:iso/x2x-tools.iso to VM 9101 as ide2`.

Start VM 9101 (it's at `corpus`), log on, elevated PowerShell. If the CD isn't `D:`,
use its letter instead.

```powershell
robocopy D:\x2x C:\x2x-tools /e; Expand-Archive C:\x2x-tools\x2x-portable-x86.zip C:\x2x-portable -Force; C:\x2x-portable\x2x\x2x.cmd assess --live --json C:\x2x-fixtures\live-x86.json --html C:\x2x-fixtures\live-x86.html; "exit code $LASTEXITCODE"; shutdown /s /t 0
```

✅ `VERDICT: OK` (or `OK_WITH_WARNINGS`), then `exit code 0`, and the VM shuts down.

### B3. Boot VM 9101 into WinPE with the x64 ISO as a second CD (~10 min)

On the host:

```bash
qm set 9101 --ide2 local:iso/x2x-winpe-amd64.iso,media=cdrom --ide3 local:iso/Win10_22H2_English_x64v1.iso,media=cdrom --boot 'order=ide2;sata0' && qm start 9101
```

Open the VM's console. In the WinPE command prompt, type these one at a time. The first
line finds the x64 image on whichever drive letter the CD got.

```bat
for %d in (D E F G H I J K) do @for %f in (wim esd) do @if exist %d:\sources\install.%f set IMG=%d:\sources\install.%f
```

```bat
echo IMG=%IMG%
```

✅ It shows a path ending in `install.esd` or `install.wim`.

```bat
x2x assess --root D:\ --system-partition C:\ --image %IMG% --json D:\x2x-fixtures\winpe.json --html D:\x2x-fixtures\winpe.html
```

```bat
echo exit code %errorlevel%
```

✅ The same verdict as in B2, then `exit code 0`. (`C:` is System Reserved and `D:` is
Windows here. If not, run `echo list vol | diskpart` and adjust.)

```bat
x2x plan --root D:\ --system-partition C:\ --image %IMG% --out D:\x2x-fixtures --dry-run > D:\x2x-fixtures\plan-dryrun.txt 2>&1
```

This takes 2–5 min with no output on screen, because it goes to the file.

```bat
echo exit code %errorlevel%
```

✅ `exit code 0`

```bat
wpeutil shutdown
```

### B4. Collect the results and reset the VM (~2 min)

```bash
qm set 9101 --boot order=sata0 --ide2 none,media=cdrom && /root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9101 --dest /root/x2x-out/9101-tr005 --commit-repo /root/x86-to-x64-converter && qm rollback 9101 corpus
```

✅ It pushes the reports (`live-x86.*`, `winpe.*`, `plan.json`, `plan.sha256`,
`assessment.json`, `plan-dryrun.txt`) to the `test-results` branch. Part B is done.

---

## What to send back

- **If every ✅ matched:** nothing. Just tell me "A and B done". I read the results from the repo.
- **If a step failed:** the step number (e.g. "B3") and the last ~30 lines on screen.
  A photo of the console is fine. If `x2x plan` fails, its error is in `plan-dryrun.txt`,
  and B4 still pushes that file.
- **If your setup differs:** say which VMIDs, storage names or ISO names you used.

Never send customer data. Everything above comes from throwaway test VMs.

## What comes after (no action yet)

**TR-003: first real conversion.** Once x2x can convert, this is one command on the
Proxmox host (`tools/proxmox/x2x-run-test.sh`). It makes a linked clone of 9101@corpus,
converts it in WinPE, boots it, checks every corpus item still works, then rolls a second
clone back and checks it's byte-identical. I'll add it here when it's ready.
