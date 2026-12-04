# Proxmox test lab for x2x

One-time setup of the two reference VMs and the fixture loop. Later
milestones add the automated runner (`tools/proxmox/x2x-run-test.sh`, M4) on
top of the same VMs.

| VMID | Name | Purpose |
|---|---|---|
| 9101 | `x2x-golden-x86-19045-pro` | **Golden x86**: Win10 22H2 x86 Pro, fully updated. Source for every conversion test. |
| 9102 | `x2x-oracle-x64-19045-pro` | **Oracle x64**: same edition/build, x64. Ground truth for what a 32-bit app looks like on x64. |
| 9150–9189 | (runner clones) | Linked/full clones the runner creates and destroys. |
| 9190 | `x2x-bench-arch` | Arch bench VM for the Linux path (M5). |

Both VMs: SeaBIOS + i440fx, **SATA (AHCI)** disk, **e1000** NIC, CPU type
`x86-64-v2-AES` (or `host`). Those devices have inbox drivers on both
architectures, so a converted disk boots without driver injection. That's
deliberate: driver injection is tested separately, later.

Throwaway credentials baked into the answer file: **`x2xadmin` / `x2x-Throwaway-1!`**.
Time zone is set to *Mountain Standard Time* on purpose (a non-default value
the conversion must carry over).

---

## 0. Host prep (once, ~5 min)

On the Proxmox host as root:

```bash
apt update && apt install -y git ntfs-3g genisoimage qemu-utils
```

```bash
git clone https://github.com/oreo1298/x86-to-x64-converter.git /root/x86-to-x64-converter
```

The fixture loop pushes to a `fixtures` branch, so the host needs write access
to the private repo. Simplest is a deploy key:

```bash
ssh-keygen -t ed25519 -N '' -f /root/.ssh/x2x_deploy -C x2x-proxmox
```

```bash
cat /root/.ssh/x2x_deploy.pub
```

Add that key in GitHub → repo → Settings → Deploy keys → *Allow write access*. Then:

```bash
git -C /root/x86-to-x64-converter remote set-url origin git@github.com:oreo1298/x86-to-x64-converter.git
```

```bash
git -C /root/x86-to-x64-converter config core.sshCommand "ssh -i /root/.ssh/x2x_deploy -o IdentitiesOnly=yes"
```

## 1. ISOs (once)

Upload to the `local` ISO storage (`/var/lib/vz/template/iso/`):

- Windows 10 22H2 **x86** ISO and **x64** ISO, same language (English (US)
  assumed by the answer file). From Microsoft's download page or the Media
  Creation Tool. Note the exact file names.
- `virtio-win.iso` (stable) from
  <https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/>.
  It's only used for the QEMU guest agent (`guest-agent\qemu-ga-*.msi`);
  the VMs don't use virtio devices.

## 2. Create the VMs (~2 min to create, ~20 min unattended install each)

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-vm-create.sh --vmid 9101 --arch x86 --role golden --iso local:iso/Win10_22H2_English_x32v1.iso --virtio local:iso/virtio-win.iso
```

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-vm-create.sh --vmid 9102 --arch x64 --role oracle --iso local:iso/Win10_22H2_English_x64v1.iso --virtio local:iso/virtio-win.iso
```

(Adjust `--iso` names, and `--storage`/`--bridge` if yours aren't
`local-lvm`/`vmbr0`.) The script builds `x2x-unattend-<vmid>.iso` (answer
file + `\x2x\` tools), creates the VM and starts it. Setup partitions the disk
as **MBR: 500 MB System Reserved (active) + C:**, installs Pro with
Microsoft's generic (non-activating) Pro key, creates `x2xadmin`, logs on once,
turns off hibernation/Fast Startup, copies the tools to `C:\x2x-tools\` and
installs the QEMU guest agent.

If your ISO's install image isn't named exactly `Windows 10 Pro`, setup stops
at the edition picker: pick Pro and it carries on.

## 3. Update both VMs fully (~1–2 h, mostly waiting)

In each VM: Settings → Windows Update → install everything, reboot, repeat
until it says you're up to date (including the .NET cumulative updates).
Skip optional feature updates. Both VMs should end on the **same UBR**; check with:

```bat
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v UBR
```

Then, inside each VM, confirm Fast Startup is off and shut down fully:

```bat
powercfg /a
```

```bat
shutdown /s /t 0
```

## 4. Tidy hardware and snapshot `clean` (~1 min)

On the host (repeat for 9102):

```bash
qm set 9101 --ide2 none,media=cdrom --delete ide0,ide3
```

```bash
qm snapshot 9101 clean --description "22H2 x86 Pro 19045.<UBR> fully updated, no apps"
```

`ide2` stays as an empty CD drive: the runner later inserts the converter ISO there.

## 5. Collect the `clean` fixtures (~20–40 min per VM)

Boot the VM, log on as `x2xadmin`, open **an elevated PowerShell** and run
(on the x64 oracle use label `oracle-x64-19045-pro-clean`):

```powershell
powershell -ExecutionPolicy Bypass -File C:\x2x-tools\collector\Collect-X2XFixture.ps1 -Label golden-x86-19045-pro-clean -IAcknowledgeThisIsATestVM
```

Expected tail of the output:

```
... step: manifest
...   C:\: 2xxxxx entries (...), N errors, NNNN MiB hashed, 00:1x:xx
... packing
... done in 00:2x:xx; 0 error(s); output:
...   C:\x2x-fixtures\golden-x86-19045-pro-clean.zip (xx.x MB)
```

A few dozen manifest `errors` (access denied on a handful of protected paths)
are normal; step errors (`error: ...` lines) are not, so send those back.

Shut the VM down (`shutdown /s /t 0`), then on the host:

```bash
/root/x86-to-x64-converter/tools/proxmox/x2x-pull-fixture.sh --vmid 9101 --dest /root/x2x-out/9101-clean --commit-repo /root/x86-to-x64-converter
```

That mounts the stopped VM's disk read-only, copies `C:\x2x-fixtures\*.zip*`,
checks SHA-256, and pushes them to the `fixtures` branch (in a temporary git
worktree; your checkout isn't touched). Then throw away the collection run:

```bash
qm rollback 9101 clean
```

## 6. Corpus and `corpus` snapshot

The corpus installer (`tools/corpus/`) is defined in
[docs/CORPUS.md](CORPUS.md). Run it in each VM (from the `clean` state), shut
down, snapshot `corpus`, then collect with labels
`golden-x86-19045-pro-corpus` / `oracle-x64-19045-pro-corpus` exactly as in
step 5 and roll back to `corpus` afterwards.

## Notes

- Never run the collector on a customer machine. It refuses to start without
  `-IAcknowledgeThisIsATestVM` because the output contains SAM/SECURITY.
- If GitHub refuses a push because a part is > 100 MB, rerun the collector with
  `-PartSizeMB 50`.
- Snapshots on LVM-thin and ZFS are cheap; the runner (M4) uses linked clones
  of these snapshots, so don't delete `clean`/`corpus`.
