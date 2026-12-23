# Notices for the `rattle` executable

`rattle` is under the Apache License 2.0. It is linked statically, and holds the work below. `bootstrap/notices.sh` copies each file unchanged, and fills in the last table.

| Part | Files |
|---|---|
| The compiler, and the work that it adapts | `rattle/` |
| AnTT, and the work that it adapts. These also cover AnTT's libraries, which aren't linked. | `antt/` |
| The standard library of rustc 1.99.0-nightly (d453bdd8f 2026-08-14) | `toolchain/` |
| That toolchain's musl | `rattle/bootstrap/LICENSE-MUSL` |
| Its unwinder, start files and arithmetic routines, from LLVM | `rattle/bootstrap/LICENSE-LIBUNWIND`, and `compiler_builtins` below |

musl's text is that of 1.2.6. It differs from that of 1.2.5, which is linked, only in one contributor's name.

## Crates

Each has a folder in `crates/`.

| Crate | Version | License |
|---|---|---|
| addr2line | 0.27.1 | Apache-2.0 OR MIT |
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| cfg-if | 1.0.4 | MIT OR Apache-2.0 |
| compiler_builtins | 0.1.160 | MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0) |
| gimli | 0.34.0 | MIT OR Apache-2.0 |
| hashbrown | 0.17.1 | MIT OR Apache-2.0 |
| itoa | 1.0.18 | MIT OR Apache-2.0 |
| libc | 0.2.189 | MIT OR Apache-2.0 |
| memchr | 2.8.3 | Unlicense OR MIT |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 |
| num-bigint | 0.4.6 | MIT OR Apache-2.0 |
| num-integer | 0.1.47 | MIT OR Apache-2.0 |
| num-traits | 0.2.19 | MIT OR Apache-2.0 |
| object | 0.39.1 | Apache-2.0 OR MIT |
| rustc-demangle | 0.1.28 | MIT/Apache-2.0 |
| serde_core | 1.0.229 | MIT OR Apache-2.0 |
| serde_json | 1.0.151 | MIT OR Apache-2.0 |
| zmij | 1.0.23 | MIT |
