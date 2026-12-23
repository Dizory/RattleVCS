# Native host experiments against public Forge 0.29

This is a separate **source-only experiment**, not Forge 0.30, a production
server, or a deployment update. Use synthetic repositories on a local machine.
The public 0.29 application and its Python runtime are not modified. No route
in Forge loads these experiments. Never attach a real repository, account,
credential, listener or webhook to the lab.

| Slice | What it actually does |
|---|---|
| Rust metadata host | One finite IPv4-loopback GET returns the pinned synthetic loose `main` commit, parents, tree OID and a bounded list of root entries. Rust does descriptor-anchored reads and transport/worker bounds; freshly built Rattle `rv-core` does Git decompression, OID check, commit and tree decoding. No blob endpoint, packed repos, mutations, authentication or Git server. |
| Rattle branch policy + Rust bridge | Pure Rattle validates ASCII branch names and bounded branch/prefix/lock inventory. Rust sends one bounded frame through an unnamed socketpair and checks the response/exit. It neither opens a repository nor grants access, creates refs, or publishes a transaction. The Python policy in the exact public .29 source is an independent **test oracle**, not a server fallback. |
| Optional TLS FFI | A Rattle test client calls the existing **system OpenSSL** library. A disposable local private CA and a loopback echo server test verified peer, wrong name, wrong CA and missing CA. No TLS implementation or production certificate, TLS termination, SNI/mTLS coverage, secure installation claim or physical ARM qualification. |

## Prepare verified local inputs

On x86-64 Linux use Bash, GNU core utilities, stock Git, curl, Python 3.11+
for QA, a host C toolchain for native Rust linking, and optional system OpenSSL
development libraries for the TLS fixture. Supply a fresh detached **public
0.29 source** directory, not a deployment ZIP, clone with `.git`, or built
checkout. Its Git tree is `3c1142759fdb72b24eb1f17cc5230df10b5941af`.
The scripts check both this tree and every file in its source manifest without
modifying it. See [provenance](PROVENANCE.md) for required local archive pins.
No script downloads tools or source. Run builds in an isolated, no-egress
environment; tests optionally exercise local loopback, nothing external.

```sh
export RATTLE_HOME=/abs/verified/extracted-rattle
export RV_RATTLE_ARCHIVE=/abs/verified/rattle-x86_64-linux.tar.zst
export RV_RUST_HOME=/abs/verified/installed-rust-1.85.1
export RV_RUST_DIST=/abs/verified/rust-component-archives
sh scripts/build.sh /abs/detached-public-029 /abs/new-native-build
sh scripts/verify.sh /abs/detached-public-029 /abs/new-native-build
# Optional isolated test; uses locally installed OpenSSL.
RV_TEST_TLS_FFI=1 sh scripts/verify.sh /abs/detached-public-029 /abs/new-native-build
```

For an optional Rust ARM64 cross-build set `RV_BUILD_ARM64=1` on the build
command and provide the pinned ARM64 musl target package. Tests accept an
explicit verified `RV_QEMU_X86_64` for the branch guest, or both
`RV_QEMU_AARCH64` and `RV_ARM_QEMU_X86_64` for nested metadata-host emulation
from x86. These are different emulation paths, not a result on physical ARM.
The Rattle guests produced here remain x86-64 Linux ELF.

The metadata verifier compiles its exact-byte guest binding from locally
rebuilt, verified source; it does not assume a historical ELF SHA. Building
in a new directory may change embedded Rattle source and debug paths and
therefore the binary digest. Use fresh output checksums and exercise functional
parity. Do not publish the local executables, compiler cache, toolchain,
certificates, logs or fixture data. Builds and tests do not establish a proof
of the whole program.

[Safety and release criteria](REVIEW.md) ·
[Русское описание](README.ru.md)
