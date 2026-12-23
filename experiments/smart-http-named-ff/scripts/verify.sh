#!/bin/sh
set -eu
umask 077
test "$#" -eq 2 && test "$(id -u)" != 0
d=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1");out=$(realpath -- "$2");g="$out/guests";sdk="$out/ff/read/arm"
(cd "$d";sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$d/../smart-http-readonly/scripts/verify_public029.py" "$base"
(cd "$out/runtime";sha256sum --strict --check --status "$d/SOURCE-RESULT.sha256")
(cd "$g";sha256sum --strict --check --status ../INPUT-ELF.sha256)
export PYTHONPATH="$out/qa"
python3 -B "$d/qa/named_fixture.py" "$base" "$out/host" "$g" --baseline "$d/qa/reference-named-029.json"
python3 -B "$d/qa/named_crash.py" "$base" "$out/host" "$g" "$out/qa/cli"
if test -f "$out/host-aarch64";then
 python3 -B "$d/qa/named_fixture.py" "$base" "$out/host-aarch64" "$g" --baseline "$d/qa/reference-named-029.json" \
 --outer "$sdk/qemu/qemu-aarch64" --emulator "$sdk/qemu/qemu-x86_64" --sysroot "$sdk/sysroot" --wrapper "$out/qa/nested-policy"
fi
