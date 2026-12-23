#!/bin/sh
# QA only. All credentials/repos live in point-in-time disposable fixtures.
set -eu
test "$(id -u)" != 0
test "$#" -eq 2
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1")
out=$(realpath -- "$2")
(cd "$lab" && sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$lab/scripts/verify_public029.py" "$base"
(cd "$out/core" && sha256sum --strict --check NATIVE-BUILD.sha256)
(cd "$out/guests" && sha256sum --strict --check "$out/INPUT-ELF.sha256")
cmp -- "$out/core/rv-core" "$out/guests/rv-core"
export LC_ALL=C
git --version
g="$out/guests"
arm="$out/arm"
(cd "$lab"
 python3 -B pat/qa/differential.py "$base" "$g/rv-forge-check-pat" "$g/rv-forge-pat-policy"
 python3 -B host/qa/smart_stock.py "$base" "$out/rattle-smart-fixture-host" \
    "$g/rv-core" "$g/rv-upload-read" "$g/rv-forge-check-pat" "$g/rv-forge-pat-policy"
 python3 -B wire/test_upload_read.py --forge "$base" --guest "$g/rv-upload-read" --core "$out/core/rv-core"
 if [ -f "$out/rattle-smart-fixture-host-aarch64" ]; then
   tmp=$(mktemp -d)
   trap 'rm -rf -- "$tmp"' EXIT
   trap 'exit 1' HUP INT TERM
   install -m 0500 "$g/rv-forge-pat-policy" "$tmp/pat-policy"
   python3 -B pat/qa/differential.py "$base" "$g/rv-forge-check-pat-aarch64" "$tmp/pat-policy" \
     --qemu-for-policy "$out/qa-nested-policy" --arm-checker-emulator "$arm/qemu/qemu-aarch64" \
     --arm-checker-sysroot "$arm/sysroot"
   python3 -B host/qa/smart_stock.py "$base" "$out/rattle-smart-fixture-host-aarch64" \
     "$g/rv-core" "$g/rv-upload-read" "$g/rv-forge-check-pat-aarch64" "$g/rv-forge-pat-policy" \
     --outer "$arm/qemu/qemu-aarch64" --emulator "$arm/qemu/qemu-x86_64" --sysroot "$arm/sysroot" \
     --policy-emulator "$out/qa-nested-policy"
 fi
)
