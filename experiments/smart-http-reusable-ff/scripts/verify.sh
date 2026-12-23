#!/bin/sh
set -eu
umask 077
test "$#" -eq 2 && test "$(id -u)" != 0
d=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1");out=$(realpath -- "$2");ff="$out/ff";g="$ff/guests";s="$ff/read/arm"
(cd "$d" && sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$d/../smart-http-readonly/scripts/verify_public029.py" "$base"
(cd "$g" && sha256sum --strict --check --status ../INPUT-ELF.sha256)
python3 -B "$d/qa/reusable_fixture.py" "$base" "$out/host" "$g" --baseline "$d/qa/reference-029-native.json"
python3 -B "$d/qa/crash_restart.py" "$base" "$out/host" "$g" "$out/qa/cli"
if test -f "$out/host-aarch64"; then
 python3 -B "$d/qa/reusable_fixture.py" "$base" "$out/host-aarch64" "$g" --baseline "$d/qa/reference-029-native.json" \
 --outer "$s/qemu/qemu-aarch64" --emulator "$s/qemu/qemu-x86_64" --sysroot "$s/sysroot" --wrapper "$out/qa/smart-nested-policy"
fi
