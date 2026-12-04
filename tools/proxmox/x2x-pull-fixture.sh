#!/usr/bin/env bash
# Copy collector output (C:\x2x-fixtures\*.zip*, *.sha256) out of a STOPPED
# test VM's disk, read-only, verify checksums, and optionally commit it to the
# repo's 'fixtures' branch.
#
#   x2x-pull-fixture.sh --vmid 9101 --dest /root/x2x-fixtures [--commit-repo /root/x86-to-x64-converter]
#
# Works with LVM/LVM-thin, ZFS zvols, raw files (losetup) and qcow2 (qemu-nbd).
# Needs: ntfs-3g (apt install ntfs-3g), and qemu-nbd for qcow2.
set -euo pipefail
vmid="" dest="" repo="" disk_key="sata0"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmid) vmid="$2"; shift 2;; --dest) dest="$2"; shift 2;;
    --commit-repo) repo="$2"; shift 2;; --disk) disk_key="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[[ -n "$vmid" && -n "$dest" ]] || { sed -n '2,10p' "$0"; exit 2; }
status="$(qm status "$vmid" | awk '{print $2}')"
[[ "$status" == stopped ]] || { echo "VM $vmid is $status; shut it down first (inside Windows: shutdown /s /t 0)" >&2; exit 1; }

volid="$(qm config "$vmid" | awk -v k="$disk_key:" '$1==k {print $2}' | cut -d, -f1)"
[[ -n "$volid" ]] || { echo "no $disk_key disk on VM $vmid" >&2; exit 1; }
path="$(pvesm path "$volid")"
if [[ ! -e "$path" && "$path" == /dev/*/* ]]; then lvchange -ay "${path#/dev/}" || true; fi
[[ -e "$path" ]] || { echo "disk path $path not found" >&2; exit 1; }

mnt="$(mktemp -d)"; dev=""; nbd=""
cleanup() {
  mountpoint -q "$mnt" && umount "$mnt" || true
  [[ -n "$dev" ]] && losetup -d "$dev" 2>/dev/null || true
  [[ -n "$nbd" ]] && qemu-nbd -d "$nbd" >/dev/null 2>&1 || true
  rmdir "$mnt" 2>/dev/null || true
}
trap cleanup EXIT

if [[ "$path" == *.qcow2 ]]; then
  modprobe nbd max_part=16
  for n in /dev/nbd{0..15}; do
    if [[ "$(cat /sys/block/${n#/dev/}/size)" == 0 ]]; then nbd="$n"; break; fi
  done
  [[ -n "$nbd" ]] || { echo "no free nbd device" >&2; exit 1; }
  qemu-nbd --read-only -c "$nbd" "$path"; sleep 1; base="$nbd"; sep="p"
else
  dev="$(losetup --read-only --find --show --partscan "$path")"; sleep 1; base="$dev"; sep="p"
fi

found=""
for part in "${base}${sep}"*; do
  [[ "$(blkid -o value -s TYPE "$part" 2>/dev/null || true)" == ntfs ]] || continue
  mount -t ntfs-3g -o ro "$part" "$mnt" 2>/dev/null || continue
  if [[ -d "$mnt/x2x-fixtures" ]]; then
    mkdir -p "$dest"
    shopt -s nullglob
    files=("$mnt"/x2x-fixtures/*.zip "$mnt"/x2x-fixtures/*.zip.[0-9][0-9][0-9] "$mnt"/x2x-fixtures/*.sha256)
    [[ ${#files[@]} -gt 0 ]] || { echo "x2x-fixtures exists but has no output (did the collector finish?)" >&2; exit 1; }
    cp -v "${files[@]}" "$dest/"
    found="$part"
  fi
  umount "$mnt"
  [[ -n "$found" ]] && break
done
[[ -n "$found" ]] || { echo "no NTFS partition with \\x2x-fixtures found" >&2; exit 1; }

(cd "$dest" && for s in *.sha256; do sha256sum -c "$s"; done)
echo "fixtures copied to $dest"

if [[ -n "$repo" ]]; then
  # Commit in a throwaway worktree so the caller's checkout is never touched.
  wt="$(mktemp -d)"; rmdir "$wt"
  git -C "$repo" fetch origin fixtures 2>/dev/null || true
  if git -C "$repo" rev-parse --verify -q origin/fixtures >/dev/null; then
    git -C "$repo" worktree add -B fixtures "$wt" origin/fixtures
  else
    git -C "$repo" worktree add --detach "$wt"
    (cd "$wt" && git checkout -q --orphan fixtures && git rm -rfq . && \
      printf '# x2x fixtures (test VMs only, throwaway credentials)\n' > README.md && git add README.md)
  fi
  for s in "$dest"/*.sha256; do
    label="$(basename "$s" .sha256)"
    mkdir -p "$wt/fixtures/$label"
    cp "$dest/$label".zip* "$s" "$wt/fixtures/$label/"
    git -C "$wt" add "fixtures/$label"
  done
  git -C "$wt" commit -m "fixtures: $(ls "$dest"/*.sha256 | xargs -n1 basename | sed 's/.sha256//' | paste -sd' ')"
  git -C "$wt" push -u origin fixtures
  git -C "$repo" worktree remove "$wt"
fi
