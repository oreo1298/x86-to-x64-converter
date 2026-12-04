#!/usr/bin/env bash
# Create an x2x test VM (golden x86 or oracle x64) on a Proxmox VE host and
# start the unattended Windows install.
#
#   x2x-vm-create.sh --vmid 9101 --arch x86 --role golden \
#       --iso local:iso/Win10_22H2_English_x32v1.iso --virtio local:iso/virtio-win.iso
#   x2x-vm-create.sh --vmid 9102 --arch x64 --role oracle \
#       --iso local:iso/Win10_22H2_English_x64v1.iso --virtio local:iso/virtio-win.iso
#
# Options: --storage local-lvm  --isostore local  --bridge vmbr0  --disk-gb 64
#          --cpu x86-64-v2-AES  --mem 4096  --edition "Windows 10 Pro"  --name NAME
# Hardware: SeaBIOS + i440fx, SATA (AHCI) disk, e1000 NIC: inbox drivers on
# both architectures, so the converted disk boots without driver injection.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
vmid="" arch="" role="" iso="" virtio=""
storage="local-lvm" isostore="local" bridge="vmbr0" disk=64 cpu="x86-64-v2-AES" mem=4096
edition="Windows 10 Pro" name=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmid) vmid="$2"; shift 2;; --arch) arch="$2"; shift 2;; --role) role="$2"; shift 2;;
    --iso) iso="$2"; shift 2;; --virtio) virtio="$2"; shift 2;; --storage) storage="$2"; shift 2;;
    --isostore) isostore="$2"; shift 2;; --bridge) bridge="$2"; shift 2;; --disk-gb) disk="$2"; shift 2;;
    --cpu) cpu="$2"; shift 2;; --mem) mem="$2"; shift 2;; --edition) edition="$2"; shift 2;;
    --name) name="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[[ -n "$vmid" && -n "$arch" && -n "$role" && -n "$iso" && -n "$virtio" ]] || { sed -n '2,16p' "$0"; exit 2; }
[[ "$arch" == x86 || "$arch" == x64 ]] || { echo "--arch x86|x64" >&2; exit 2; }
command -v qm >/dev/null || { echo "run this on the Proxmox host" >&2; exit 1; }
if qm status "$vmid" >/dev/null 2>&1; then echo "VM $vmid already exists" >&2; exit 1; fi

ed_slug="$(tr 'A-Z ' 'a-z-' <<<"${edition#Windows 10 }")"
[[ -n "$name" ]] || name="x2x-${role}-${arch}-19045-${ed_slug}"
cname="$(tr 'a-z' 'A-Z' <<<"X2X-${role:0:4}-${arch}")"

uaiso="x2x-unattend-${vmid}.iso"
isodir="$(dirname "$(pvesm path "${isostore}:iso/${uaiso}")")"
"$here/x2x-make-unattend-iso.sh" --arch "$arch" --computername "$cname" --edition "$edition" --out "$isodir/$uaiso"

qm create "$vmid" --name "$name" --ostype win10 --machine pc --bios seabios \
  --cpu "$cpu" --cores 2 --sockets 1 --memory "$mem" --balloon 0 \
  --sata0 "${storage}:${disk},discard=on" \
  --net0 "e1000,bridge=${bridge}" \
  --ide2 "${iso},media=cdrom" --ide0 "${virtio},media=cdrom" --ide3 "${isostore}:iso/${uaiso},media=cdrom" \
  --boot 'order=ide2;sata0' --agent enabled=1 --vga std --tablet 1 \
  --description "x2x ${role} VM (${arch}, ${edition}). Throwaway creds: x2xadmin / x2x-Throwaway-1!"
qm start "$vmid"
cat <<MSG
VM $vmid ($name) started; Windows Setup runs unattended (~15-25 min) and
auto-logs on once as x2xadmin. Then follow docs/PROXMOX.md from step "Update".
Console: Proxmox web UI -> $vmid -> Console.
MSG
