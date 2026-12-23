# Build inputs, licensing and reproducibility

First-party experiment source is MIT, like the public Forge baseline. The
three included source closures were imported from the producer-frozen
metadata, branch-policy and TLS labs; `SOURCE-ORIGIN.tsv` distinguishes
portable handoff adaptations from unchanged lab source. No closed-source or
external implementation has been copied here.

## Rattle

- Official open compiler source [Anthropic Rattle at pinned commit](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56).
- Verified external [community rattleup build](https://github.com/mikamika06/rattleup/releases/tag/rattle-3237c1496),
  `rattle-x86_64-linux.tar.zst` SHA-256
  `71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f`.
  Installed `SHA256SUMS` is separately pinned and verified; the compiler and
  wrapper are checked by the source recipes. The compiler and bundled
  libraries retain their own licenses; see the distribution notices and the
  public Forge `THIRD_PARTY/` mirror, not this lab's root MIT grant.
- The metadata host imports exactly the native source build of public 0.29,
  not a precompiled deployment guest. The separately compiled branch worker
  is new Rattle authored code, with no formal-verification claim.

## Rust, system tools, and optional FFI

- [Rust 1.85.1 release](https://github.com/rust-lang/rust/releases/tag/1.85.1),
  compiler commit `4eb161250e340c8f48f66e2b929ef4a5bed7c181`. Supply the
  official `rustc-1.85.1-x86_64-unknown-linux-gnu.tar.xz`,
  `cargo-1.85.1-x86_64-unknown-linux-gnu.tar.xz`, and
  `rust-std-1.85.1-x86_64-unknown-linux-gnu.tar.xz` in `RV_RUST_DIST`.
  Optional cross-build uses the matching
  `rust-std-1.85.1-aarch64-unknown-linux-musl.tar.xz`.
  Exact SHA-256 pins and installed-file verification are in
  `scripts/verify_rust_inputs.py`. The checked-in Cargo lockfiles contain no
  third-party Cargo packages. Rust compiler, std and Cargo retain their
  [upstream license and copyright notices](https://github.com/rust-lang/rust/tree/1.85.1);
  the native GNU build uses local system libc/linker; the optional Rust
  cross-build uses musl from the external sysroot.
- Optional QEMU is not included. The known test pins correspond to the
  [Debian QEMU user](https://tracker.debian.org/pkg/qemu) package
  `1:10.0.13+ds-0+deb13u1`, sourced independently from signed package
  metadata. QEMU retains its [upstream license terms](https://www.qemu.org/docs/master/about/license.html).
- The isolated TLS test links the system's existing OpenSSL, not private or
  vendored binaries. For OpenSSL 3 the [upstream license](https://www.openssl.org/source/license.html)
  is separate. The optional Python/OpenSSL QA generates its own temporary
  certificates and secrets under mode 0700 and removes them after the test.
- This tree ships no executables, linked libraries, generated proofs,
  OS package archives or fonts. Before redistributing an actual container
  or linked artifact, audit exact packages/linked libraries and associated
  source/notice obligations separately. This source inventory is not a
  container SBOM. System linker/libc/OpenSSL independently affect output.
