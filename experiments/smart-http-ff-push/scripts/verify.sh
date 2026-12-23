#!/bin/sh
# Only synthetic stock Git fixtures; all HTTP connections are local loopback.
set -eu
umask 077
test "$(id -u)" != 0 && test "$#" -eq 3
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1"); read=$(realpath -- "$2"); out=$(realpath -- "$3")
(cd "$lab" && sha256sum --strict --check --status SOURCE-FILES.sha256)
"$lab/scripts/check_read.sh" "$read"
python3 -B "$read/scripts/verify_public029.py" "$base"
(cd "$out/guests" && sha256sum --strict --check ../INPUT-ELF.sha256)
(cd "$out/read/core" && sha256sum --strict --check NATIVE-BUILD.sha256)
g="$out/guests"; qa="$out/qa"; sdk="$out/read/arm"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$tmp/writer"
cp -R -- "$lab/writer/." "$tmp/writer/"
install -m 0600 -- "$read/pat/src/schema6-public029.sql" "$tmp/writer/src/schema6-public029.sql"
git --version
python3 -B "$tmp/writer/qa/fence.py" "$base" "$qa/fence" "$g/rv-forge-write-policy.x86_64.verified" \
 --library-sample "$qa/pinned-pair"
python3 -B "$lab/qa/smart_push.py" "$base" "$out/rattle-smart-push-fixture-host" "$g"
python3 -B "$lab/receive/test_receive_plan.py" --forge "$base" --guest "$g/rv-receive-plan.x86_64.verified" \
 --guests "$out/read/core"
if [ -f "$out/rattle-smart-push-fixture-host-aarch64" ]; then
 python3 -B "$tmp/writer/qa/fence.py" "$base" "$qa/fence-aarch64" "$g/rv-forge-write-policy.x86_64.verified" \
   --emulator "$sdk/qemu/qemu-aarch64" --ld "$sdk/sysroot" --policy-qemu "$qa/writer-nested-policy" \
   --library-sample "$qa/pinned-pair-aarch64"
 python3 -B "$lab/qa/smart_push.py" "$base" "$out/rattle-smart-push-fixture-host-aarch64" "$g" \
   --outer "$sdk/qemu/qemu-aarch64" --emulator "$sdk/qemu/qemu-x86_64" \
   --sysroot "$sdk/sysroot" --policy-emulator "$qa/smart-nested-policy"
fi
