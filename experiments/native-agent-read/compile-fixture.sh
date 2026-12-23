#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Pinned Rattle + system SQLite; build out of tree and never read a live DB.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
: "${RATTLE_HOME:?Use the verified x86-64 Rattle distribution}"
[ "$#" -eq 1 ] && [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ]
RATTLE_HOME=$(cd -- "$RATTLE_HOME" && pwd)
out=$(realpath -- "$1")
[ ! -e "$out" ] && [ ! -L "$out" ]
[ "$(cat "$RATTLE_HOME/UPSTREAM_COMMIT")" = "3237c1496bb7566637d2bacf51c67d8c984d4e56" ]
(cd "$RATTLE_HOME" && printf '%s\n' \
    'f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  bin/rattle' \
    '894c67342d0736805b0720beb747e27a06b678e7fa60569d4b3e4a82b6f83930  bin/rattle-run' | sha256sum -c -)
r="$RATTLE_HOME/bin/rattle"
tool="$RATTLE_HOME/toolchain"
libs=$(sed -n 's/^LIBRARY=//p' "$tool/steps/layout")
bd=$(sed -n 's/^BIN=//p' "$tool/steps/layout")
: "${RV_SQLITE_LIB:?Set the validated shared SQLite library}"
: "${RV_CRYPTO_LIB:?Set the validated shared OpenSSL crypto library}"
sqlite=$RV_SQLITE_LIB
[ -f "$sqlite" ]
stage=$(mktemp -d "$(dirname -- "$out")/.acl-build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
ifs=(); cgis=(); bodies=()
for library in ${libs//,/ }; do
  p="$tool/root/$bd/library/$library/$library"
  ifs+=(--interface "$p.rti"); cgis+=(--codegen-interface "$p.rtc"); bodies+=("$p.rtb")
done
id=repo_views
"$r" bodies --threads 2 --crate-name "$id" --library-crates "$libs" \
  --output "$stage/p.rtb" --export-output "$stage/p.rtg" "${ifs[@]}" "${cgis[@]}" "$root/native/repo_views.rs"
"$r" object --threads 2 --crate-name "$id" --library-crates "$libs" -O3 --whole-program \
  --output "$stage/p.rts" "$stage/p.rtb" "${bodies[@]}"
"$r" imports --crate-name "$id" --library-crates "$libs" --output "$stage/p.imports.o" "$stage/p.rts"
cc -no-pie "$stage/p.imports.o" "$sqlite" "$RV_CRYPTO_LIB" -o "$stage/p.image"
"$r" link --unproved --crate-name "$id" --library-crates "$libs" --image "$stage/p.image" \
  --output "$stage/rv-agent-repo-views-fixture" "$stage/p.rts"
chmod 0555 "$stage/rv-agent-repo-views-fixture"
ln -T "$stage/rv-agent-repo-views-fixture" "$out"
