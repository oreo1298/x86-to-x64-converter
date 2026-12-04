#!/usr/bin/env bash
# Rebuild the tiny PE test binaries in tests/data/pe (needs mingw-w64: Arch
# `pacman -S mingw-w64-gcc`, Debian/Ubuntu `apt install gcc-mingw-w64`).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; out="$here/../../tests/data/pe"; tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
echo 'int main(void){return 0;}' > "$tmp/m.c"
i686-w64-mingw32-windres "$here/src/version.rc" -O coff -o "$tmp/v32.o"
i686-w64-mingw32-gcc -Os -s "$tmp/m.c" "$tmp/v32.o" -o "$out/x2xtest32.exe"
x86_64-w64-mingw32-windres "$here/src/version.rc" -O coff -o "$tmp/v64.o"
x86_64-w64-mingw32-gcc -Os -s "$tmp/m.c" "$tmp/v64.o" -o "$out/x2xtest64.exe"
ls -la "$out"
