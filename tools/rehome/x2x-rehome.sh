#!/usr/bin/env bash
# x2x test lab on Rehome (github.com/oreo1298/Disk-to-VM-Manager) instead of Proxmox.
# Same VMs, same answer file, same fixtures; docs/TESTING-REHOME.md walks through it.
#
#   x2x-rehome.sh create --role golden --arch x86 --iso Win10_22H2_English_x32v1.iso --virtio virtio-win.iso
#   x2x-rehome.sh create --role oracle --arch x64 --iso Win10_22H2_English_x64v1.iso --virtio virtio-win.iso
#        [--edition "Windows 10 Pro"] [--name NAME] [--memory 4G] [--cpus 2] [--disk 64G] [--disk-dir DIR]
#   x2x-rehome.sh prep VM                     after Setup: drop the install CDs, boot from disk0 (VM off)
#   x2x-rehome.sh checkpoint VM NAME [DESC]   offline checkpoint (VM off, no RAM), like `qm snapshot`
#   x2x-rehome.sh revert VM NAME              disks back to NAME, CDs and boot order back to the
#                                             lab baseline (`qm rollback` restores both; Rehome only the disks)
#   x2x-rehome.sh tools VM                    build x2x-tools.iso and insert it in cd0
#   x2x-rehome.sh winpe VM WINPE.iso X64.iso  cd0 = WinPE, cd1 = the x64 ISO, boot cd0, start (VM off)
#   x2x-rehome.sh pull VM DEST [--commit-repo REPO]   copy C:\x2x-fixtures out of the stopped VM's disk
#
# Run as your normal user (the one whose Rehome VMs these are). `pull` asks for sudo only to
# attach the qcow2 read-only (qemu-nbd) and mount it; git runs as you.
# Hardware, as on Proxmox: SeaBIOS + MBR, SATA (AHCI) disk, e1000 NIC: inbox drivers on both
# architectures, so the converted disk boots without driver injection. Rehome's own choices
# (Q35, local-time clock, Hyper-V enlightenments) are kept; never accept its "switch to faster
# devices" (virtio) offer on these VMs, and never run `rehome patch` on them.
# Generated ISOs go to $X2X_LAB/iso (default ~/x2x-lab/iso).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
px="$repo/tools/proxmox"
lab="${X2X_LAB:-$HOME/x2x-lab}"
REHOME="${REHOME:-rehome}"

die() { echo "x2x-rehome: $*" >&2; exit 1; }
usage() { sed -n '2,22p' "$0"; exit 2; }
rh() { "$REHOME" "$@"; }
need_rehome() {
  command -v "$REHOME" >/dev/null || die "rehome not found (install it, or set REHOME=/path/to/bin/rehome)"
  [[ $EUID -ne 0 || -n "${X2X_REHOME_ALLOW_ROOT:-}" ]] || die "run as your normal user, not root: Rehome keeps VMs per user"
}
json_get() {  # python expression over `d` (the parsed JSON on stdin)
  python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"
}
need_stopped() {
  local st; st="$(rh status "$1")" || die "no Rehome VM called $1"
  case "$st" in
    stopped) ;;
    saved) die "$1 has a saved memory state; start it and shut Windows down, or: rehome discard-state $1" ;;
    *) die "$1 is $st; shut it down first (inside Windows: shutdown /s /t 0)" ;;
  esac
}
cd_ids() { rh info "$1" --json | json_get "' '.join(c['id'] for c in d.get('cdroms', []))"; }
baseline_media() {  # one empty CD drive (cd0), boot from disk0
  local vm="$1" ids extra=() id
  ids="$(cd_ids "$vm")"
  for id in $ids; do [[ "$id" == cd0 ]] || extra+=(--remove-cd "$id"); done
  [[ " $ids " == *" cd0 "* ]] || extra+=(--add-cd "")
  rh set "$vm" "${extra[@]}" --boot disk0
  rh cd "$vm" --drive cd0
}

cmd_create() {
  local role="" arch="" iso="" virtio="" edition="Windows 10 Pro" name="" mem=4G cpus=2 disk=64G diskdir=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --role) role="$2"; shift 2;; --arch) arch="$2"; shift 2;; --iso) iso="$2"; shift 2;;
      --virtio) virtio="$2"; shift 2;; --edition) edition="$2"; shift 2;; --name) name="$2"; shift 2;;
      --memory) mem="$2"; shift 2;; --cpus) cpus="$2"; shift 2;; --disk) disk="$2"; shift 2;;
      --disk-dir) diskdir="$2"; shift 2;;
      *) die "create: unknown arg $1";;
    esac
  done
  [[ -n "$role" && -n "$arch" && -n "$iso" && -n "$virtio" ]] || usage
  [[ "$role" == golden || "$role" == oracle ]] || die "--role golden|oracle"
  [[ "$arch" == x86 || "$arch" == x64 ]] || die "--arch x86|x64"
  [[ -f "$iso" ]] || die "$iso: not found"
  [[ -f "$virtio" ]] || die "$virtio: not found"
  [[ -n "$name" ]] || name="x2x-${role}-${arch}"
  if rh status "$name" >/dev/null 2>&1; then die "a Rehome VM called $name already exists"; fi
  local cname ua
  cname="$(tr 'a-z' 'A-Z' <<<"X2X-${role:0:4}-${arch}")"
  mkdir -p "$lab/iso"
  ua="$lab/iso/x2x-unattend-${name}.iso"
  "$px/x2x-make-unattend-iso.sh" --arch "$arch" --computername "$cname" --edition "$edition" --out "$ua"
  local args=(create --name "$name" --iso "$(realpath "$iso")" --extra-iso "$(realpath "$virtio")"
              --extra-iso "$ua" --firmware bios --tpm none --disk "$disk" --disk-bus sata
              --nic-model e1000 --memory "$mem" --cpus "$cpus")
  [[ -z "$diskdir" ]] || args+=(--disk-dir "$diskdir")
  rh "${args[@]}"
  rh set "$name" --notes "x2x ${role} VM (${arch}, ${edition}). Throwaway creds: x2xadmin / x2x-Throwaway-1!"
  rh start "$name"
  cat <<MSG
$name started; Windows Setup runs unattended (~15-25 min) and logs on once as x2xadmin.
Watch it in the Rehome window (or: rehome console $name). Then docs/TESTING-REHOME.md, A4.
MSG
}

cmd_prep() {
  [[ $# -eq 1 ]] || usage
  need_stopped "$1"
  baseline_media "$1"
  echo "$1: install CDs removed; cd0 empty; boots from disk0"
}

cmd_checkpoint() {
  [[ $# -ge 2 ]] || usage
  local vm="$1" name="$2" desc="${3:-}"
  need_stopped "$vm"
  if rh checkpoint list "$vm" --json | NAME="$name" json_get "any(c.get('name') == __import__('os').environ['NAME'] for c in d['checkpoints'])" | grep -qx True; then
    die "$vm already has a checkpoint called $name (rehome checkpoint list $vm)"
  fi
  rh checkpoint create "$vm" "$name" -d "$desc"
}

cmd_revert() {
  [[ $# -eq 2 ]] || usage
  need_stopped "$1"
  rh checkpoint revert "$1" "$2"
  baseline_media "$1"
  echo "$1: at checkpoint $2; cd0 empty; boots from disk0"
}

cmd_tools() {
  [[ $# -eq 1 ]] || usage
  rh status "$1" >/dev/null || die "no Rehome VM called $1"
  mkdir -p "$lab/iso"
  "$px/x2x-tools-iso.sh" --out "$lab/iso/x2x-tools.iso"
  rh cd "$1" "$lab/iso/x2x-tools.iso" --drive cd0
}

cmd_winpe() {
  [[ $# -eq 3 ]] || usage
  local vm="$1" winpe="$2" x64="$3"
  [[ -f "$winpe" ]] || die "$winpe: not found"
  [[ -f "$x64" ]] || die "$x64: not found"
  need_stopped "$vm"
  baseline_media "$vm"
  rh set "$vm" --add-cd "$(realpath "$x64")" --boot cd0
  rh cd "$vm" "$(realpath "$winpe")" --drive cd0
  rh start "$vm"
  echo "$vm boots WinPE from cd0; the x64 ISO is cd1. Continue at B3 in docs/TESTING-REHOME.md."
  echo "Opening the console (close it when WinPE has shut down)..."
  rh console "$vm" || echo "no console window here: open $vm in the Rehome window"
}

cmd_pull() {
  [[ $# -ge 2 ]] || usage
  local vm="$1" dest="$2" commit=""; shift 2
  while [[ $# -gt 0 ]]; do
    case "$1" in --commit-repo) commit="$2"; shift 2;; *) die "pull: unknown arg $1";; esac
  done
  need_stopped "$vm"
  local disk
  disk="$(rh disk list "$vm" --json | json_get "next(x['file'] for x in d if x['id'] == 'disk0')")"
  [[ -f "$disk" ]] || die "$vm: disk0 file $disk not found"
  mkdir -p "$dest"; dest="$(realpath "$dest")"
  sudo "$px/x2x-pull-fixture.sh" --image "$disk" --dest "$dest"
  sudo chown -R "$(id -u):$(id -g)" "$dest"
  if [[ -n "$commit" ]]; then
    "$px/x2x-pull-fixture.sh" --commit-only --dest "$dest" --commit-repo "$(realpath "$commit")"
  fi
}

[[ $# -ge 1 ]] || usage
sub="$1"; shift
case "$sub" in
  create|prep|checkpoint|revert|tools|winpe|pull) need_rehome; "cmd_$sub" "$@" ;;
  -h|--help|help) usage ;;
  *) die "unknown command $sub (create, prep, checkpoint, revert, tools, winpe, pull)" ;;
esac
