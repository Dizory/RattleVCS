#!/bin/sh
# Stock Git, local NGINX TLS, pinned official MCP Python SDK in QA only.
set -eu
umask 077
test "$(id -u)" != 0
test "$#" -eq 3 || test "$#" -eq 4
d=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1");out=$(realpath -- "$2");nginx=$(realpath -- "$3")
rest="$d/../native-agent-read";common="$d/../native-host"
test -x "$nginx"
(cd "$d" && sha256sum --strict --check --status SOURCE-FILES.sha256)
(cd "$rest" &&
 printf '%s  SOURCE-FILES.sha256\n' 49eb9345091b85a2a56b20baabee521afbba9943e13ccce7525ad33616906901 |sha256sum --strict -c - &&
 sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$common/scripts/verify_public029.py" "$base"
(cd "$out" && sha256sum --strict --check FIXTURE-BUILD.sha256)
(cd "$out/reference-guests" && sha256sum --strict --check NATIVE-BUILD.sha256)
export PYTHONPATH="$rest"
if test "$#" -eq 4;then
 qemu=$(realpath -- "$4"); test -x "$qemu"
 python3 -B "$d/qa/interoperability.py" --reference "$base" --guests "$out/reference-guests" \
   --nginx "$nginx" --rattle "$out/rv-mcp-read9-fixture" --qemu "$qemu" --report "$out/public-qemu.json"
else
 python3 -B "$d/qa/interoperability.py" --reference "$base" --guests "$out/reference-guests" \
   --nginx "$nginx" --rattle "$out/rv-mcp-read9-fixture" --report "$out/public-native.json"
fi
