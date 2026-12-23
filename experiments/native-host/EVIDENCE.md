# Independent local acceptance of this source handoff

Basis: the exact public Forge 0.29 detached Git tree
`3c1142759fdb72b24eb1f17cc5230df10b5941af`. It remained unmodified. No
production services, accounts, provider calls or public repository writes
were involved. Builds did not fetch dependencies. All network fixtures
used only ephemeral IPv4 loopback.

| Check | Result |
|---|---|
| Source provenance | Verified all baseline manifest entries and tree; verified pinned Rattle distribution and installed file checksums; verified the pinned Rust compiler/Cargo/x86-64 standard-library and AArch64-musl archives and 97 installed execution/sysroot files. |
| Real build | Five existing Rattle guests and their narrow separate proof verdict rebuilt from public 0.29; new branch-policy guest rebuilt from Rattle source. Rust metadata and bridge built with the pinned compiler for Linux x86-64 and AArch64 musl. None of these executables is distributed in this handoff. |
| Metadata | Actual stock Git JSON parity, before/after `fsck --strict`, rejection of unwanted request properties and stale tips, and fixture binding checks passed on native Linux x86-64 and on an AArch64 Rust host under nested QEMU with an actual ARM-host x86 emulator. |
| Branch policy | Matched 28,289 lexical cases and 48 generated inventory cases across three policy operations, plus bound/refusal cases and stock Git branch inventory, in each of native x86-64 and explicit x86 QEMU guest modes. The Rust bridge's three functional worker tests passed in each mode. AArch64 Rust bridge compiled; the exercised Rust bridge itself was x86-64. |
| TLS FFI | System OpenSSL: trusted synthetic peer exchanged one byte; wrong hostname, untrusted signer and missing CA were refused before application data. This did not exercise a production TLS server. |
| Repeatability | Independent source import matched byte for byte. Same Rattle core source at the same path yielded byte-identical ELF in independent compiler caches; a different source directory yielded different ELF bytes, and both ELFs contained their build source path. Build outputs, including Rust hosts embedding the guest, must not be copied into this source package. |

This supports a standalone experimental source PR under the stated lab
boundary. It does not qualify a production Forge release, prove general Git
parity, remove Python from Forge, or demonstrate physical ARM64 behavior.
