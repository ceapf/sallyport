#!/usr/bin/env bash
# tests/scripts/card_look_test.sh — scripts/card-look.sh says yes for one device and five driver
# files as WSL gives them, and says what is wrong otherwise; it and the preflight start nothing on
# the card. No card is needed: the device is /dev/null and the files are empty. Runs via
# `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'chmod -R u+rwx "$tmp"; rm -rf "$tmp"' EXIT
wsl="$tmp/wsl"
driver="$wsl/drivers/nv_test.inf_amd64_1"
fail=0
bad() { echo "FAIL: $*"; fail=1; }

# A computer as it should be: the driver's folder beside another one, of a printer, say.
fresh() {
  chmod -R u+rwx "$tmp"
  rm -rf "$wsl"
  mkdir -p "$wsl/lib" "$driver" "$wsl/drivers/printer.inf_amd64_2"
  touch "$wsl/lib/libdxcore.so" "$wsl/lib/libcuda.so.1" "$wsl/drivers/printer.inf_amd64_2/printer.dll"
  touch "$driver/libcuda.so.1.1" "$driver/libnvdxgdmal.so.1" "$driver/nvcubins.bin"
}

# expect <status> <words of the line> [<device>]
expect() {
  local status=0 out
  out="$(bash "$root/scripts/card-look.sh" "${3:-/dev/null}" "$wsl" 2>&1)" || status=$?
  [ "$status" = "$1" ] || bad "'$2': status $status, not $1 ($out)"
  grep -qF -- "$2" <<<"$out" || bad "no '$2' in: $out"
  [ "$(wc -l <<<"$out")" = 1 ] || bad "'$2': more than one line: $out"
}

fresh; expect 0 "the device and the driver's five files are there"

# The device.
expect 1 "$tmp/none: no such device" "$tmp/none"
touch "$tmp/plain"; expect 1 "$tmp/plain: not a character device" "$tmp/plain"
ln -s /dev/null "$tmp/link"; expect 1 "$tmp/link: not a character device" "$tmp/link"

# WSL's own two files.
for f in libdxcore.so libcuda.so.1; do
  fresh; rm "$wsl/lib/$f"; expect 1 "$wsl/lib/$f: missing"
  fresh; rm "$wsl/lib/$f"; ln -s /dev/null "$wsl/lib/$f"; expect 1 "$wsl/lib/$f: not a regular file"
done

# The driver's folder: the one that holds all three names.
for f in libcuda.so.1.1 libnvdxgdmal.so.1 nvcubins.bin; do
  fresh; rm "$driver/$f"; expect 1 "no folder in $wsl/drivers holds the driver's three files"
  fresh; rm "$driver/$f"; ln -s /dev/null "$driver/$f"; expect 1 "$driver/$f: not a regular file"
done
fresh; rm -r "$wsl/drivers"; expect 1 "no folder in $wsl/drivers holds the driver's three files"
fresh; cp -r "$driver" "$wsl/drivers/nv_test.inf_amd64_3"
expect 1 "2 folders in $wsl/drivers hold the driver's three files"
# A folder whose name starts with a dot counts; a link to a folder does not.
fresh; cp -r "$driver" "$wsl/drivers/.hidden"
expect 1 "2 folders in $wsl/drivers hold the driver's three files"
fresh; ln -s "$driver" "$wsl/drivers/other"
expect 0 "the device and the driver's five files are there"
# A folder that cannot be looked into could be the second one.
fresh; chmod 000 "$wsl/drivers/printer.inf_amd64_2"
if [ "$(id -u)" != 0 ]; then
  expect 1 "$wsl/drivers/printer.inf_amd64_2: cannot be looked into"
fi

# A folder's name is shown so that a terminal does nothing with it, and on one line.
odd=$'nv\n\e[31mred'
fresh; mv "$driver" "$wsl/drivers/$odd"
rm "$wsl/drivers/$odd/nvcubins.bin"; ln -s /dev/null "$wsl/drivers/$odd/nvcubins.bin"
expect 1 "/nv\\n\\E[31mred/nvcubins.bin': not a regular file"
if [ "$(id -u)" != 0 ]; then
  fresh; mkdir -m 000 "$wsl/drivers/$odd"
  expect 1 "/nv\\n\\E[31mred': cannot be looked into"
fi

# Wrong use.
status=0; bash "$root/scripts/card-look.sh" /dev/null >/dev/null 2>&1 || status=$?
[ "$status" = 64 ] || bad "one argument: status $status, not 64"

# Neither script hands the card to a container or runs a tool of the driver's: comments aside, no
# line names a device or mount option or such a tool.
for s in card-look.sh doctor.sh; do
  code="$(grep -vE '^[[:space:]]*#' "$root/scripts/$s")"
  if grep -nE -- '--device|--mount|--gpus|nvidia-smi|nvidia-ctk|nvidia\.com/gpu' <<<"$code"; then
    bad "$s uses the card"
  fi
done
# shellcheck disable=SC2016 # the text is looked for as it stands
grep -qF '"$SCRIPT_DIR/card-look.sh"' "$root/scripts/doctor.sh" || bad "doctor.sh does not call card-look.sh"

[ "$fail" = 0 ] && echo "card_look_test: ok"
exit "$fail"
