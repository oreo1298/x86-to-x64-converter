#!/usr/bin/env bash
# Build the answer-file ISO for an x2x test VM: autounattend.xml + the x2x
# tools folder (collector, corpus installer) under \x2x\.
#
#   x2x-make-unattend-iso.sh --arch x86|x64 --computername NAME --out FILE.iso
#       [--edition "Windows 10 Pro"] [--key VK7JG-NPHTM-C97JM-9MPGT-3V66T]
#       [--user x2xadmin] [--password 'x2x-Throwaway-1!'] [--timezone "Mountain Standard Time"]
#
# The default key is Microsoft's public *generic* Pro install key (selects the
# edition, does not activate). Credentials are throwaway test credentials.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"

arch="" ; name="" ; out=""
edition="Windows 10 Pro"
key="VK7JG-NPHTM-C97JM-9MPGT-3V66T"
user="x2xadmin"
password='x2x-Throwaway-1!'
tz="Mountain Standard Time"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) arch="$2"; shift 2;;
    --computername) name="$2"; shift 2;;
    --out) out="$2"; shift 2;;
    --edition) edition="$2"; shift 2;;
    --key) key="$2"; shift 2;;
    --user) user="$2"; shift 2;;
    --password) password="$2"; shift 2;;
    --timezone) tz="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[[ -n "$arch" && -n "$name" && -n "$out" ]] || { sed -n '2,12p' "$0"; exit 2; }
case "$arch" in
  x86) uarch=x86; qga=qemu-ga-i386.msi;;
  x64) uarch=amd64; qga=qemu-ga-x86_64.msi;;
  *) echo "--arch must be x86 or x64" >&2; exit 2;;
esac

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
xmlesc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' <<<"$1"; }
sed -e "s|@ARCH@|$uarch|g" \
    -e "s|@COMPUTERNAME@|$(xmlesc "$name")|g" \
    -e "s|@EDITION@|$(xmlesc "$edition")|g" \
    -e "s|@PRODUCTKEY@|$key|g" \
    -e "s|@USER@|$(xmlesc "$user")|g" \
    -e "s|@PASSWORD@|$(xmlesc "$password")|g" \
    -e "s|@TIMEZONE@|$(xmlesc "$tz")|g" \
    -e "s|@QGAMSI@|$qga|g" \
    "$here/autounattend.xml.in" > "$stage/autounattend.xml"

mkdir -p "$stage/x2x"
echo "x2x tools" > "$stage/x2x/x2x-marker.txt"
cp -r "$repo/tools/collector" "$stage/x2x/collector"
[[ -d "$repo/tools/corpus" ]] && cp -r "$repo/tools/corpus" "$stage/x2x/corpus"
git -C "$repo" rev-parse HEAD > "$stage/x2x/x2x-commit.txt" 2>/dev/null || true

if command -v genisoimage >/dev/null; then
  genisoimage -quiet -J -joliet-long -r -V X2XUNATTEND -o "$out" "$stage"
elif command -v xorriso >/dev/null; then
  xorriso -as mkisofs -quiet -J -joliet-long -r -V X2XUNATTEND -o "$out" "$stage"
else
  echo "need genisoimage or xorriso (apt install genisoimage)" >&2; exit 1
fi
echo "wrote $out"
