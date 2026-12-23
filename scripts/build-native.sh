#!/bin/sh
# All five release helpers from Rattle-authored source, with the original narrow AnTT check.
# Build on x86-64 Linux. The build does not download or replace any inputs.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
src="$root/core-source-v07"
: "${RATTLE_HOME:?set RATTLE_HOME to the externally verified rattleup toolchain}"
RATTLE_HOME=$(CDPATH= cd -- "$RATTLE_HOME" && pwd)
export RATTLE_HOME
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || {
    echo "Native build needs an x86-64 Linux build stage." >&2; exit 2;
}
[ "$(cat "$RATTLE_HOME/UPSTREAM_COMMIT")" = "3237c1496bb7566637d2bacf51c67d8c984d4e56" ]
(cd "$RATTLE_HOME" &&
 printf '%s\n' \
  'f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  bin/rattle' \
  '894c67342d0736805b0720beb747e27a06b678e7fa60569d4b3e4a82b6f83930  bin/rattle-run' | sha256sum -c -)
destination="${1:-$root/build/native}"
mkdir -p -- "$destination"
out=$(CDPATH= cd -- "$destination" && pwd)
for name in rv-core rv-pack rv-indexpack rv-blobstream rv-deltastream NATIVE-BUILD.sha256 rv-core.sha256 rv-blobstream.sha256 rv-deltastream.sha256; do
    [ ! -e "$out/$name" ] && [ ! -L "$out/$name" ] || {
        echo "Output already exists: $name" >&2; exit 2;
    }
done
stage=$(mktemp -d "$out/.building.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
XDG_CACHE_HOME="$stage/cache"
export XDG_CACHE_HOME
cd "$src"
for proof_source in decision.rt file_decision.rt merge_decision.rt length.rt; do
    cmp "$proof_source" "proof/src/$proof_source"
done
"$RATTLE_HOME/bin/rattle-run" --release --build-only -o "$stage/rv-core" object.rs
"$RATTLE_HOME/bin/rattle-run" --proved --release --threads 2 --name length_proof --build-only -o "$stage/proof-verdict" proof
"$stage/proof-verdict"
"$RATTLE_HOME/bin/rattle-run" --release --build-only -o "$stage/rv-pack" pack_cli.rs
"$RATTLE_HOME/bin/rattle-run" --release --build-only -o "$stage/rv-indexpack" import_cli.rs
"$RATTLE_HOME/bin/rattle-run" --release --build-only -o "$stage/rv-blobstream" blob_stream.rs
"$RATTLE_HOME/bin/rattle-run" --release --build-only -o "$stage/rv-deltastream" delta_stream.rs
(cd "$stage" &&
 sha256sum rv-core rv-pack rv-indexpack >rv-core.sha256 &&
 sha256sum rv-blobstream >rv-blobstream.sha256 &&
 sha256sum rv-deltastream >rv-deltastream.sha256 &&
 cat rv-core.sha256 rv-blobstream.sha256 rv-deltastream.sha256 >NATIVE-BUILD.sha256)
for name in rv-core rv-pack rv-indexpack rv-blobstream rv-deltastream NATIVE-BUILD.sha256 rv-core.sha256 rv-blobstream.sha256 rv-deltastream.sha256; do
    mode=0555
    case "$name" in *.sha256) mode=0644 ;; esac
    chmod "$mode" "$stage/$name"
    # link(2) fails closed if another builder created the destination.
    ln -T -- "$stage/$name" "$out/$name"
done
