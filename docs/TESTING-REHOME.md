# Testing x2x on Rehome instead of Proxmox

This is the same procedure as [TESTING.md](TESTING.md) (Parts A and B, TR-002 and TR-005),
run on [Rehome](https://github.com/oreo1298/Disk-to-VM-Manager) on your Linux PC instead
of a Proxmox host. The Windows-side steps are identical. Only the host commands change, and
each one is a single `tools/rehome/x2x-rehome.sh` command.

| Part | What | Hands-on | Wall clock | Test request |
|---|---|---|---|---|
| **A** | Two reference VMs, four fixtures | ~30 min | 3–4 h (installs and updates run by themselves) | TR-002 |
| **B** | WinPE ISO, then the first assessment and plan on a real 32-bit Windows | ~30 min | ~40 min | TR-005 |

**Build both VMs in the same lab.** The oracle diff compares the golden x86 VM with the
oracle x64 VM, so both must have the same virtual hardware. Two Rehome VMs, or two Proxmox
VMs, but not one of each.

Rehome is at 0.3.x, and this would be its first run with real Windows. If a step fails and
it looks like Rehome rather than x2x, say so. Switching to the Proxmox guide is always
possible: nothing here is shared with it.

What you need:
- a Linux PC with KVM, Rehome (0.3.29 or newer) and `rehome doctor` all green;
- about 8 GB of free RAM to run both VMs at once (4 GB each; one at a time also works);
- about 150 GB of free disk where Rehome keeps its disks (`rehome disk folder` shows it;
  `--disk-dir` in A3 puts these two VMs elsewhere);
- the Win10 22H2 **x86** and **x64** ISOs (English (US), from Microsoft's download page);
- `virtio-win.iso` (only the QEMU guest agent is used from it);
- for part B, a Windows 10/11 x64 PC where you can install the Windows ADK.

Run the host commands as **your normal user**, not root. Rehome keeps VMs per user.
`x2x-rehome.sh pull` asks for your sudo password itself, only to attach the VM disk
read-only. Run every Windows command in an **elevated** PowerShell or Command Prompt.

Lab hardware: SeaBIOS + MBR, SATA (AHCI) disk, e1000 NIC, so both architectures use inbox
drivers. The script sets this up. Rehome's other defaults (Q35, local-time clock, Hyper-V
enlightenments) stay. On these two VMs:
- **never** accept Rehome's offer to install guest tools or "switch to faster devices"
  (virtio);
- **never** run `rehome patch`.

A conversion must boot on the hardware the VM already has.

---

## Part A: the lab (TR-002)

### A1. Prepare the PC (5 min, once)

Arch / CachyOS:

```bash
sudo pacman -S --needed git ntfs-3g libisoburn qemu-img python
```

Debian / Ubuntu:

```bash
sudo apt install git ntfs-3g genisoimage qemu-utils python3
```

(You need `ntfs-3g`, an ISO writer (xorriso or genisoimage) and `qemu-nbd`. On Arch,
`qemu-nbd` is in `qemu-img`.)

Clone the repo with the GitHub login you already use on this PC. The script pushes the
fixtures with it:

```bash
git clone git@github.com:oreo1298/x86-to-x64-converter.git ~/x86-to-x64-converter
```

If this PC has no SSH key on GitHub, either run `gh auth login` and clone the `https://`
URL, or create a deploy key as in TESTING.md A1.

```bash
mkdir -p ~/x2x-lab/iso ~/x2x-lab/out && sudo modprobe nbd max_part=16 && echo ok
```

✅ `ok`. (If `modprobe nbd` fails, your kernel lacks the `nbd` module, and the fixture pulls
in A6 won't work. Tell me which kernel you run.)

### A2. Put the ISOs in `~/x2x-lab/iso` (once)

- `Win10_22H2_English_x32v1.iso` (x86);
- `Win10_22H2_English_x64v1.iso` (x64);
- `virtio-win.iso` (stable, from
  <https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/>).

If your file names differ, use your names in the next step.

### A3. Create both VMs (2 min, then ~20 min unattended install each)

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh create --role golden --arch x86 --iso ~/x2x-lab/iso/Win10_22H2_English_x32v1.iso --virtio ~/x2x-lab/iso/virtio-win.iso
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh create --role oracle --arch x64 --iso ~/x2x-lab/iso/Win10_22H2_English_x64v1.iso --virtio ~/x2x-lab/iso/virtio-win.iso
```

Add `--disk-dir /path/on/a/big/drive` to put the disk elsewhere. The VMs are called
`x2x-golden-x86` and `x2x-oracle-x64`. They show up in Rehome's window, which is where you
watch and use them. They install by themselves, both at the same time if you like.
Windows Setup uses x2x's answer file (account `x2xadmin` / `x2x-Throwaway-1!`), not
Rehome's automatic installation. If setup stops at an edition picker, choose
**Windows 10 Pro** and it carries on.

✅ Each VM ends at the desktop, logged on as `x2xadmin`.

### A4. Fully update both VMs (1–2 h, mostly waiting)

Exactly as TESTING.md A4. In **each** VM: Windows Update until "You're up to date". Both
must show the **same** number for:

```bat
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v UBR
```

```bat
powercfg /a
```

(It should say hibernation is not available or turned off.)

```bat
shutdown /s /t 0
```

### A5. Take the `clean` checkpoint (1 min)

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh prep x2x-golden-x86 && ~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh checkpoint x2x-golden-x86 clean "22H2 x86 Pro fully updated, no apps"
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh prep x2x-oracle-x64 && ~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh checkpoint x2x-oracle-x64 clean "22H2 x64 Pro fully updated, no apps"
```

✅ `Created checkpoint "clean" (rehome-…).` for each. `prep` removes the install CDs, leaves
one empty CD drive (`cd0`) and boots from the disk. Checkpoints are always taken with the
VM off, so they hold no memory, like `qm snapshot` here.

### A6. Collect the `clean` fixtures (20–40 min per VM)

**x2x-golden-x86:** start it in Rehome, log on, elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label golden-x86-19045-pro-clean -IAcknowledgeThisIsATestVM
```

✅ It ends with `done in 00:2x:xx; 0 error(s)`. A few dozen *manifest* errors (access
denied) are normal; lines starting with `error:` are not.

```powershell
shutdown /s /t 0
```

On the PC:

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh pull x2x-golden-x86 ~/x2x-lab/out/golden-clean --commit-repo ~/x86-to-x64-converter
```

✅ It asks for your sudo password, prints `fixtures copied to ...`, then `checksums ok`, and
pushes.

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh revert x2x-golden-x86 clean
```

**x2x-oracle-x64:** the same, with label `oracle-x64-19045-pro-clean`:

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label oracle-x64-19045-pro-clean -IAcknowledgeThisIsATestVM
```

```powershell
shutdown /s /t 0
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh pull x2x-oracle-x64 ~/x2x-lab/out/oracle-clean --commit-repo ~/x86-to-x64-converter
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh revert x2x-oracle-x64 clean
```

### A7. Install the test corpus and take the `corpus` checkpoint (~15 min per VM)

In **each** VM (it's back at `clean`): start it, log on, elevated PowerShell. The VM
needs internet for `-RealApps`. Rehome's NAT network is enough.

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

On the PC:

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh checkpoint x2x-golden-x86 corpus "clean + x2x test corpus"
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh checkpoint x2x-oracle-x64 corpus "clean + x2x test corpus"
```

Install the real apps on both VMs on the same day, so both get the same versions.

### A8. Collect the `corpus` fixtures (20–40 min per VM)

Exactly like A6, with the `corpus` labels, and revert to `corpus` at the end.

**x2x-golden-x86:**

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label golden-x86-19045-pro-corpus -IAcknowledgeThisIsATestVM
```

```powershell
shutdown /s /t 0
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh pull x2x-golden-x86 ~/x2x-lab/out/golden-corpus --commit-repo ~/x86-to-x64-converter && ~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh revert x2x-golden-x86 corpus
```

**x2x-oracle-x64:**

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label oracle-x64-19045-pro-corpus -IAcknowledgeThisIsATestVM
```

```powershell
shutdown /s /t 0
```

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh pull x2x-oracle-x64 ~/x2x-lab/out/oracle-corpus --commit-repo ~/x86-to-x64-converter && ~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh revert x2x-oracle-x64 corpus
```

### A9. Check Part A worked

```bash
git -C ~/x86-to-x64-converter ls-remote origin fixtures test-results
```

✅ Two lines, one for each branch. Keep both checkpoints (`clean`, `corpus`) on both VMs.
Everything later starts from them.

---

## Part B: WinPE ISO and the first real assessment and plan (TR-005)

### B1. Build the WinPE ISO on a Windows PC (~15 min)

Exactly as TESTING.md B1. Then copy `C:\x2x-build\x2x-winpe-amd64.iso` to
`~/x2x-lab/iso/` on the Rehome PC.

### B2. Assess x2x-golden-x86 from inside Windows (~5 min)

```bash
cd ~/x86-to-x64-converter && git pull && python3 tools/package/build_portable.py --arch x86 --out dist && tools/rehome/x2x-rehome.sh tools x2x-golden-x86
```

✅ `dist/x2x-portable-x86.zip ~10 MB sha256 …`, then `Inserted … x2x-tools.iso (cd0).`

Start x2x-golden-x86 (it's at `corpus`), log on, elevated PowerShell. If the CD isn't `D:`,
use its letter instead.

```powershell
robocopy D:\x2x C:\x2x-tools /e; Expand-Archive C:\x2x-tools\x2x-portable-x86.zip C:\x2x-portable -Force; C:\x2x-portable\x2x\x2x.cmd assess --live --json C:\x2x-fixtures\live-x86.json --html C:\x2x-fixtures\live-x86.html; "exit code $LASTEXITCODE"; shutdown /s /t 0
```

✅ `VERDICT: OK` (or `OK_WITH_WARNINGS`), then `exit code 0`, and the VM shuts down.

### B3. Boot x2x-golden-x86 into WinPE with the x64 ISO as a second CD (~10 min)

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh winpe x2x-golden-x86 ~/x2x-lab/iso/x2x-winpe-amd64.iso ~/x2x-lab/iso/Win10_22H2_English_x64v1.iso
```

It starts the VM from the WinPE CD and opens its console. From here on it's exactly
TESTING.md B3: the `for %d …` line, `echo IMG=%IMG%`, `x2x assess …`, `x2x plan …`, then
`wpeutil shutdown`. Close the console window once WinPE has shut down.

### B4. Collect the results and reset the VM (~2 min)

```bash
~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh pull x2x-golden-x86 ~/x2x-lab/out/golden-tr005 --commit-repo ~/x86-to-x64-converter && ~/x86-to-x64-converter/tools/rehome/x2x-rehome.sh revert x2x-golden-x86 corpus
```

✅ It pushes the reports (`live-x86.*`, `winpe.*`, `plan.json`, `plan.sha256`,
`assessment.json`, `plan-dryrun.txt`) to the `test-results` branch. `revert` also takes
out the WinPE and x64 CDs and sets the VM to boot from its disk again. (Rehome's own
checkpoint revert restores only the disks, unlike `qm rollback`.)

---

## What to send back

Same as TESTING.md, plus one line: "Rehome", and the output of `rehome --version`.

- **If every ✅ matched:** nothing else. I read the results from the repo.
- **If a step failed:** the step number and the last ~30 lines on screen. For a Rehome
  problem, also `rehome diagnostics <vm>`.

Never send customer data. Everything above comes from throwaway test VMs.

## What comes after (no action yet)

**TR-003, the first real conversion,** will have a Rehome runner too. It reverts to
`corpus` instead of making a linked clone (Rehome's clones are full copies), boots WinPE,
converts, boots the result, and runs the corpus checks. It watches the VM with
`rehome screenshot`, `rehome wait` and the serial log, then reverts.
