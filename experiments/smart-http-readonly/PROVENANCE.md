# Source provenance and licensing

First-party experiment files use the standard MIT text from the exact public
Forge 0.29 release (tree `3c1142759fdb72b24eb1f17cc5230df10b5941af`).
`SOURCE-ORIGIN.tsv` maps included files to their input checksums; the only
host runtime transformation changes the five `include_bytes!` arguments
to use the outputs of the current source build. Test-only adaptations verify
against original public source rather than a private prebuilt guest. The
original input packages are identified for provenance, not redistributed.

The Rattle build needs the externally verified pinned community [rattleup
release](https://github.com/mikamika06/rattleup/releases/tag/rattle-3237c1496),
upstream revision `3237c1496bb7566637d2bacf51c67d8c984d4e56`; archive
`71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f`.
Use the notice sets in its distribution and in the public 0.29 sources.
Previously served guest ELF, binaries or toolchain source are not copied
here. Only the exact external complete archive and installed inventory are
accepted. It is an experimental x86-64 compiler, not a formally verified
whole Forge system.

Rust is the [official 1.85.1 Linux distribution](https://blog.rust-lang.org/2025/03/18/Rust-1.85.1/).
Use the original x86-64 GNU rustc/cargo/std `.tar.xz` archives from Rust's
distribution and optionally the matching AArch64 GNU and musl std archives.
Install the components into a dedicated prefix without fetching anything
during this lab. The verifier checks the exact official archive bytes and
each applicable installed executable and sysroot library. Cargo is
`--offline --locked` with an empty private Cargo home and no external crate
dependencies. Rust's standard library and toolchain retain their own
licenses and notices.

The stock Git and host libc/linker come from the operator's distribution,
as do system [SQLite](https://sqlite.org/copyright.html) and
[OpenSSL](https://openssl-library.org/source/license/index.html) used by
the adapter. The optional ARM test uses a verified signed Debian cross
toolchain, glibc, OpenSSL, SQLite and QEMU ([QEMU license
documentation](https://www.qemu.org/docs/master/about/license.html)).
All external software must be obtained under its own terms; this source
package neither licenses nor redistributes it. No secrets, certificates,
keys, old instance configuration, snapshots, deployment binaries or private
operator data are needed or supplied.
