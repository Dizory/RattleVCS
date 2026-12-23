#!/bin/sh
# The optional emulator is an independently authenticated operator input.
set -eu
umask 077
test "$(id -u)" != 0
test "$#" -eq 3 || test "$#" -eq 4
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1"); common=$(realpath -- "$2"); out=$(realpath -- "$3")
(cd "$lab" && sha256sum --strict --check --status SOURCE-FILES.sha256)
(cd "$common" &&
 echo '31636dba82a283177269c26598c0e1da0d5a92211f511717eabd5818eec306da  SOURCE-FILES.sha256' | sha256sum --strict -c - &&
 sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$common/scripts/verify_public029.py" "$base"
(cd "$out" && sha256sum --strict --check FIXTURE-BUILD.sha256)
(cd "$out/reference-guests" && sha256sum --strict --check NATIVE-BUILD.sha256)
for qa in http_parity issue_http pr_http discussions_http schema_scope; do
 python3 -B "$lab/$qa.py" "$base" "$out/rv-agent-read-fixture" --guests "$out/reference-guests"
done
if [ "$#" -eq 4 ]; then
 emulator=$(realpath -- "$4"); test -x "$emulator"
 for qa in http_parity issue_http pr_http discussions_http schema_scope; do
  python3 -B "$lab/$qa.py" "$base" "$out/rv-agent-read-fixture" --guests "$out/reference-guests" --emulator "$emulator"
 done
fi
