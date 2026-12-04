#!/usr/bin/env bash
# Refresh the x2x tools inside a test VM without rebuilding it: build a small ISO
# with \x2x\ (collector, corpus, portable x86 package if built) and attach it.
#
#   x2x-tools-iso.sh [--vmid N] [--out /var/lib/vz/template/iso/x2x-tools.iso]
#
# With --vmid, the ISO is attached as ide2 (the VM's empty CD drive). In the VM, elevated:
#   robocopy D:\x2x C:\x2x-tools /e        (use the CD's drive letter)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="/var/lib/vz/template/iso/x2x-tools.iso"; vmid=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmid) vmid="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/x2x"
echo "x2x tools" > "$stage/x2x/x2x-marker.txt"
cp -r "$repo/tools/collector" "$stage/x2x/collector"
cp -r "$repo/tools/corpus" "$stage/x2x/corpus"
[[ -f "$repo/dist/x2x-portable-x86.zip" ]] && cp "$repo/dist/x2x-portable-x86.zip" "$stage/x2x/"
git -C "$repo" rev-parse HEAD > "$stage/x2x/x2x-commit.txt" 2>/dev/null || true
if command -v genisoimage >/dev/null; then
  genisoimage -quiet -J -joliet-long -r -V X2XTOOLS -o "$out" "$stage"
else
  xorriso -as mkisofs -quiet -J -joliet-long -r -V X2XTOOLS -o "$out" "$stage"
fi
echo "wrote $out ($(du -h "$out" | cut -f1))"
if [[ -n "$vmid" ]]; then
  storage_path="local:iso/$(basename "$out")"
  qm set "$vmid" --ide2 "$storage_path,media=cdrom"
  echo "attached $storage_path to VM $vmid as ide2"
fi
