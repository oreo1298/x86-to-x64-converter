#!/usr/bin/env bash
# Copy collector output (C:\x2x-fixtures\*.zip*, *.sha256) and reports (*.json, *.html, *.txt) out
# of a STOPPED test VM's disk, read-only, verify checksums, and optionally commit them:
# fixtures to the repo's 'fixtures' branch, reports to 'test-results' (under <dest name>/).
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
    files=("$mnt"/x2x-fixtures/*.zip "$mnt"/x2x-fixtures/*.zip.[0-9][0-9][0-9] "$mnt"/x2x-fixtures/*.sha256 \
           "$mnt"/x2x-fixtures/*.json "$mnt"/x2x-fixtures/*.html "$mnt"/x2x-fixtures/*.txt)
    [[ ${#files[@]} -gt 0 ]] || { echo "x2x-fixtures exists but has no output (did the collector finish?)" >&2; exit 1; }
    cp -v "${files[@]}" "$dest/"
    found="$part"
  fi
  umount "$mnt"
  [[ -n "$found" ]] && break
done
[[ -n "$found" ]] || { echo "no NTFS partition with \\x2x-fixtures found" >&2; exit 1; }

(cd "$dest" && shopt -s nullglob && for s in *.sha256; do sha256sum -c "$s"; done)
echo "fixtures copied to $dest"

# Commit files to a branch of the repo in a throwaway worktree (the caller's checkout is never touched).
commit_to_branch() {  # branch, message, then groups: <subdir> <file>... --
  # Works on a detached worktree and pushes HEAD:<branch>, so no local branch is ever
  # checked out (a half-finished earlier run can't block the next one).
  local branch="$1" msg="$2"; shift 2
  local wt tmpb="x2x-tmp-$$"; wt="$(mktemp -d)"; rmdir "$wt"
  git -C "$repo" worktree prune
  git -C "$repo" fetch origin "$branch" 2>/dev/null || true
  if git -C "$repo" rev-parse --verify -q "origin/$branch" >/dev/null; then
    git -C "$repo" worktree add --detach "$wt" "origin/$branch"
  else
    git -C "$repo" worktree add --detach "$wt"
    (cd "$wt" && git checkout -q --orphan "$tmpb" && git rm -rfq --ignore-unmatch . && \
      printf '# x2x %s (test VMs only, throwaway credentials)\n' "$branch" > README.md && git add README.md)
  fi
  local sub=""
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--" ]]; then sub=""; shift; continue; fi
    if [[ -z "$sub" ]]; then sub="$1"; mkdir -p "$wt/$sub"; shift; continue; fi
    cp "$1" "$wt/$sub/"; shift
  done
  git -C "$wt" add -A
  if git -C "$wt" diff --cached --quiet; then
    echo "$branch: nothing new"
  else
    git -C "$wt" commit -m "$msg"
    git -C "$wt" push origin "HEAD:refs/heads/$branch"
  fi
  git -C "$repo" worktree remove "$wt"
  git -C "$repo" branch -D "$tmpb" >/dev/null 2>&1 || true
}

if [[ -n "$repo" ]]; then
  shopt -s nullglob
  args=()
  for s in "$dest"/*.sha256; do
    label="$(basename "$s" .sha256)"
    zips=("$dest/$label".zip*)
    [[ ${#zips[@]} -gt 0 ]] || continue          # e.g. plan.sha256: a report, not a fixture
    args+=("fixtures/$label" "${zips[@]}" "$s" --)
  done
  if [[ ${#args[@]} -gt 0 ]]; then
    commit_to_branch fixtures "fixtures: $(basename "$dest")" "${args[@]}"
  fi
  # reports and corpus results (JSON/HTML from x2x or the corpus scripts) go to test-results/<dest name>
  reports=("$dest"/*.json "$dest"/*.html "$dest"/*.txt "$dest"/plan.sha256)
  if [[ ${#reports[@]} -gt 0 ]]; then
    commit_to_branch test-results "results: $(basename "$dest")" "$(basename "$dest")" "${reports[@]}"
  fi
fi
