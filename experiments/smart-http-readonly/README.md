# RattleVCS Smart HTTP and repository PAT lab

> Rebuild from the corrected source before running this fixture. Older artifacts and hardware observations are historical and do not validate this correction. The O_PATH/statx witness leaves data descriptors to SQLite and requires a Linux kernel/filesystem that provide a trustworthy mount ID via statx or procfs. This remains a synthetic fixture, not a production rollout.

**Standalone read-only experiment.** It is not a Forge release, server migration,
production image, or a replacement for its authentication stack. Run only with a
throwaway bare Git repository, a disposable Forge 0.29 SQLite fixture and a trusted
test account. Never mount a real Forge volume, publish the IPv4-loopback port, or
put this listener behind a proxy. This lab has **no TLS**, no push, no provider
calls, no reusable production credentials and no runtime Python.

Rattle does upload-pack packet parsing/advertisement, Git canonical object/Merkle
checks, pack writing and the fixed SQLite read-policy queries plus PAT/ACL
decision. The Rust host holds filesystem handles, bounds time and bytes, brokers
child I/O, serves loopback HTTP and enforces exact fixture/ref identification.
The Rust PAT adapter uses system SQLite and OpenSSL EVP; it does not implement a
cryptographic primitive. Python is only an independent test/oracle for generating
disposable Forge 0.29 state and exercising stock Git.

## Verify and rebuild

On Linux x86-64 with GNU coreutils, Python 3.11+, stock Git, a system C toolchain,
GNU binutils, and system SQLite 3/OpenSSL 3 shared libraries, use an unprivileged account
and already provisioned pinned toolchain files. See [provenance](PROVENANCE.md).
The scripts do not fetch components. Provide the exact detached public 0.29 source
with executable bits, no .git directory, generated artifacts or extra tracked
files. The checker verifies its full Git tree and both release source manifests.
Do not use a private deployment ZIP as a substitute.

```sh
export RATTLE_HOME=/absolute/local/verified-rattleup
export RV_RATTLE_ARCHIVE=/absolute/local/pinned-rattleup.tar.zst
export RV_RUST_HOME=/absolute/local/verified-rust-1.85.1
export RV_RUST_DIST=/absolute/local/official-rust-component-archives
sha256sum --strict --check SOURCE-FILES.sha256
scripts/build.sh /absolute/public-029-source /absolute/new-build-directory
scripts/verify.sh /absolute/public-029-source /absolute/new-build-directory
```

The native adapter links to the host SQLite/OpenSSL shared libraries. If the
compiler cannot locate the system SONAMEs, supply their absolute paths via
`RV_NATIVE_SQLITE` and `RV_NATIVE_CRYPTO`; the build checks SONAMEs and architecture.
Use only distro-trusted libraries already available to the system loader.

The build recompiles the full five-product public 0.29 guest closure and
validates its generated manifest. It builds the separate Rattle protocol and
policy guests and the Rust PAT adapter from this source. Before embedding, it
checks the new input set, ELF class, machine and exact generated checksums.
Only those exact bytes are accepted by the result via its verified held file
handles. The original prototype's historical executable checksums are **not**
used. The output directory contains binaries; it is not distributable source.
Never publish the output: Rattle debug metadata can record absolute source paths.

[Optional signed Debian ARM64 and nested QEMU rehearsal](ARM64.md). Actual ARM64
executables in emulation do not count as physical ARM hardware tests.

## Supported envelope

- One fixture, one configured slug, one pinned `main` tip; standard bare SHA-1
  loose objects only. No packed inputs or refs, arbitrary refs/OIDs, tags,
  symlinks, submodules, Large Git, browse/UI, LFS, API/MCP, cookies or sessions.
- At most 128 reachable objects, 64 KiB/object, 1 MiB total canonical content and
  2 MiB output PACK limit. No delta negotiation: a finished fetch sends a
  bounded complete pack; `have` is not acknowledged as proof of possession.
- Only stock Git v0/v1 upload-pack discovery and fetch; an explicit v2 request
  falls back to v0. The listener requires HTTP/1.1 identity framing with exact
  loopback Host; no chunked/compressed request bodies. 4 KiB headers, 32 KiB POST,
  one concurrent handler, at most 64 requests with a 60s accept window and a
  bounded active request afterward.
- PAT in Basic auth only. Current bearer identity, slug, scope, role/grant,
  creation/expiry and revocation are evaluated before Git work and again before
  response. An already started response is not recalled. Real Basic passwords
  are intentionally denied, even though the released Forge supports them.
- DB and repo markers identify isolated test fixtures, not an authorization
  mechanism. The caller, emulator, operator paths and same UID are trusted.
  Linux file permission/identity checks are not a hostile same-UID sandbox.
  Classification, supplied dependency checks and byte comparisons do not prove
  the application or toolchain correct.

See [evidence](EVIDENCE.md) and [Russian quick start](README.ru.md).
