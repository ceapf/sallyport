#!/usr/bin/env bash
# scripts/card-look.sh — is the graphics card there as WSL gives it: the device and the driver's
# five files (docs/ARCHITECTURE.md §3.3)?
#
# It only looks. It starts no container, downloads nothing, opens neither the device nor a file and
# runs nothing of the driver's. `sallyd` checks more when it starts an engine on the card: owners,
# modes, mounts and what the files hold. tests/scripts/card_look_test.sh tests what it answers, and
# that no line of it names a device or mount option or a tool of the driver's.
#
# Usage: scripts/card-look.sh [<device> <wsl folder>]
#   Prints one line. Exit status: 0 when all of it is there, 1 when not, 64 for a wrong use.
set -u
shopt -s nullglob dotglob

case "$#" in
  0) device=/dev/dxg; wsl=/usr/lib/wsl ;;
  2) device="$1"; wsl="$2" ;;
  *) echo "usage: $0 [<device> <wsl folder>]" >&2; exit 64 ;;
esac
LIB_FILES=(libdxcore.so libcuda.so.1)
DRIVER_FILES=(libcuda.so.1.1 libnvdxgdmal.so.1 nvcubins.bin)

no() { printf '%s\n' "$*"; exit 1; }
shown() { printf '%q' "$1"; } # a path as text: Windows names the driver's folder
there() { [ -e "$1" ] || [ -L "$1" ]; }
regular() { # regular <path>: a file of its own, no link
  there "$1" || no "$(shown "$1"): missing"
  { [ -f "$1" ] && [ ! -L "$1" ]; } || no "$(shown "$1"): not a regular file"
}

there "$device" || no "$device: no such device"
{ [ -c "$device" ] && [ ! -L "$device" ]; } || no "$device: not a character device"
for name in "${LIB_FILES[@]}"; do regular "$wsl/lib/$name"; done

# The driver's folder has another name with every driver: it is the one that holds all three names.
drivers="$wsl/drivers"
found=()
for dir in "$drivers"/*; do
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then continue; fi
  [ -x "$dir" ] || no "$(shown "$dir"): cannot be looked into"
  for name in "${DRIVER_FILES[@]}"; do there "$dir/$name" || continue 2; done
  found+=("$dir")
done
case "${#found[@]}" in
  0) no "no folder in $drivers holds the driver's three files" ;;
  1) ;;
  *) no "${#found[@]} folders in $drivers hold the driver's three files; restart WSL after a driver update" ;;
esac
for name in "${DRIVER_FILES[@]}"; do regular "${found[0]}/$name"; done
echo "the device and the driver's five files are there"
