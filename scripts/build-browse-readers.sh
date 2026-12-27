#!/bin/sh
# Optional host-native, read-only adapters for the legacy pilot browser.
# No registry, project binaries, global installation or repository access.
set -eu
umask 022
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: $0 ABSENT_OUTPUT_DIRECTORY [RUST_TARGET]" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
target=${2:-aarch64-unknown-linux-musl}
case "$target" in
    aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) set_linker=yes ;;
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) set_linker=no ;;
    *) echo "Unsupported browser helper target: $target" >&2; exit 2 ;;
esac
out=$1
if [ -e "$out" ] || [ -L "$out" ]; then
    echo "Output path already exists: $out" >&2
    exit 2
fi
parent=$(CDPATH= cd -- "$(dirname -- "$out")" && pwd)
stage=$(mktemp -d "$parent/.browse.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
compile() {
    module=$1
    binary=$2
    set -- --edition=2021 --target "$target" -Copt-level=3 -Cpanic=abort \
        -Cstrip=symbols -Ccodegen-units=1 -Adead_code
    if [ "$set_linker" = yes ]; then set -- "$@" -Clinker=rust-lld; fi
    # Keep compiler diagnostics in the binary independent of the checkout path.
    (cd "$root/core-source-v07" && rustc "$@" "$module.rs" -o "$stage/$binary")
    chmod 0555 "$stage/$binary"
}
compile browse_core rv-core
compile pack_cli rv-pack
(cd "$stage" && sha256sum rv-core rv-pack > SHA256SUMS)
chmod 0755 "$stage"
mv -T -n -- "$stage" "$out"
test ! -d "$stage"
trap - EXIT
(cd "$out" && sha256sum -c SHA256SUMS)
