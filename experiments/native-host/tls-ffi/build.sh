#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Local, non-production ABI interoperability probe; no fetched libraries.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
: "${RATTLE_HOME:?Use the verified Rattle distribution}"
out=$(cd -- "$1" && pwd)
[ "$(cat "$RATTLE_HOME/UPSTREAM_COMMIT")" = 3237c1496bb7566637d2bacf51c67d8c984d4e56 ]
(cd "$RATTLE_HOME" && printf '%s\n' 'f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  bin/rattle' | sha256sum -c -)
r="$RATTLE_HOME/bin/rattle"
tool="$RATTLE_HOME/toolchain"
libs=$(sed -n 's/^LIBRARY=//p' "$tool/steps/layout")
bd=$(sed -n 's/^BIN=//p' "$tool/steps/layout")
ifs=(); cgis=(); bodies=()
for library in ${libs//,/ }; do
  p="$tool/root/$bd/library/$library/$library"
  ifs+=(--interface "$p.rti"); cgis+=(--codegen-interface "$p.rtc"); bodies+=("$p.rtb")
done
assemble() {
  local id=$1
  "$r" bodies --threads 2 --crate-name "$id" --library-crates "$libs" \
    --output "$out/$id.rtb" --export-output "$out/$id.rtg" "${ifs[@]}" "${cgis[@]}" "$root/$id.rs"
  "$r" object --threads 2 --crate-name "$id" --library-crates "$libs" -O3 --whole-program \
    --output "$out/$id.rts" "$out/$id.rtb" "${bodies[@]}"
  "$r" imports --crate-name "$id" --library-crates "$libs" --output "$out/$id.imports.o" "$out/$id.rts"
}
merge() {
  local id=$1 image=$2 out_file=$3
  "$r" link --unproved --crate-name "$id" --library-crates "$libs" --image "$image" \
    --output "$out_file" "$out/$id.rts"
  chmod u+x "$out_file"
}
assemble tls_probe
cc -no-pie "$out/tls_probe.imports.o" -lssl -lcrypto -o "$out/system.image"
merge tls_probe "$out/system.image" "$out/tls_probe"
