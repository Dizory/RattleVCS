#!/bin/sh
set -eu
r=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export LD_LIBRARY_PATH="$r/tools/usr/lib/x86_64-linux-gnu"
export PATH="$r/tools/usr/bin:/usr/bin:/bin"
g="$r/tools/usr/lib/gcc-cross/aarch64-linux-gnu/14"
test -d "$g"
exec "$r/tools/usr/bin/aarch64-linux-gnu-gcc-14" --sysroot="$r/sysroot" -B"$r/tools/usr/bin/" -B"$g/" \
  -B"$r/sysroot/usr/lib/aarch64-linux-gnu/" -L"$r/sysroot/usr/lib/aarch64-linux-gnu" \
  -Wl,-rpath-link,"$r/sysroot/usr/lib/aarch64-linux-gnu" "$@"
