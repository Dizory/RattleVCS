# RattleVCS one-shot fast-forward push experiment

> Rebuild from the corrected source before running this fixture. Older artifacts and hardware observations are historical and do not validate this correction. The O_PATH/statx witness leaves data descriptors to SQLite and requires a Linux kernel/filesystem that provide a trustworthy mount ID via statx or procfs. This remains a synthetic fixture, not a production rollout.

**Local synthetic fixture only.** This is not a Forge release, server upgrade,
general-purpose write service or production deployment. It uses plain HTTP on
IPv4 loopback. Use a dedicated, unprivileged test account and disposable
Git/SQLite paths. Never attach actual repositories, real credentials, public
ports, real Forge data or a reverse proxy.

The initial remote tip must already exist. The test operator fixture enrolls
one exact old → new pair for `push-demo` and only `refs/heads/main`. The
stock Git client cannot create or re-enroll a plan. Only a live write PAT for
this exact repository may advance that pair as a verified fast-forward. No
ref creation/deletion, force, unrelated refs/tags, repeat publication,
automatic replay, passwords, TLS, sessions, Large Git, LFS or public listener.

## Rebuild and verify

Requires exact detached public Forge 0.29 source and the separate Smart HTTP
read-only experiment at `../smart-http-readonly` (or its exact source-only
snapshot supplied at another path). From Linux x86-64 with ordinary system C
tools, Git, Python 3.11+, SQLite 3 and OpenSSL 3, use the externally verified
Rattle compiler and Rust/Cargo 1.85.1 as described in the
[read-only lab](../smart-http-readonly/README.md). No downloads or Cargo
registry crates. The scripts expect the original exact release source, not a
combined checkout with new experiments or private build extras.

```sh
export RATTLE_HOME=/absolute/local/verified-rattleup
export RV_RATTLE_ARCHIVE=/absolute/local/pinned-rattleup.tar.zst
export RV_RUST_HOME=/absolute/local/verified-rust-1.85.1
export RV_RUST_DIST=/absolute/local/official-rust-component-archives
scripts/build.sh /absolute/public-029-source ../smart-http-readonly /absolute/new-build-directory
scripts/verify.sh /absolute/public-029-source ../smart-http-readonly /absolute/new-build-directory
```

Optional signed Debian ARM64 GNU cross-build and nested-QEMU rehearsal use the
[read lab's offline ARM instructions](../smart-http-readonly/ARM64.md):
append `/absolute/amd64-index /absolute/arm64-index /absolute/debian-packages`
to the build command, then use the same verification command. Unlike the
previous read-only musl host, this write host itself links system SQLite/OpenSSL
and is built for GNU on AMD64 and ARM64. The native build accepts supplied
system shared-library paths via optional `RV_NATIVE_SQLITE`/`RV_NATIVE_CRYPTO`.
It doesn't use a hardcoded private library or historical guest binary.

The build checks the public read manifest and applies a small source overlay
in a new private workspace. Unchanged read Rust modules, the PAT checker and
schema 6 source are shared. All five public 0.29 Rattle guests and the added
read/write policy and wire guests are rebuilt and checked; the host embeds
only its freshly built target-specific executable bytes. Do not publish the
generated outputs: Rattle debug metadata can include absolute source paths.

## Publication and recovery

1. Check the live scoped write PAT for receive discovery and POST. Rattle plans
   exactly one request; Rust checks it against the pre-enrolled fixture before
   inspecting the PACK.
2. Validate the incoming PACK, index, Git object IDs and full closure. Only
   verified incoming objects and already reachable local bases are eligible.
   Extra/unrelated objects, external thin PACK bases or invalid ancestry refuse the update. Re-export
   of the resulting reachable closure must also fit.
3. Recheck write permission and install complete verified loose objects
   without overwriting existing objects. Refusal can leave complete
   unreachable objects; it must not move the ref.
4. One Rust process holds the repo guard and SQLite `BEGIN IMMEDIATE`, checks
   the Rattle write policy at the fence, syncs the expected ref lock's inode
   witness, applies the CAS and fsyncs the ref directory before reporting a
   durable publication. A revocation committed before this fence is respected;
   competing SQLite writes wait while the fence is held. Revocation cannot
   recall a completed ref publication.
5. After ambiguous publication, stop writes and withhold positive Git
   acknowledgement. Do not retry, remove a ref lock or repair based on target
   OID equality. The writer's offline `inspect-fixture` distinguishes exact
   recorded inode/bytes, not published, or ambiguous. On a stopped synthetic
   fixture the built separate QA CLI also exposes that inspection as
   `BUILD/qa/fence inspect-fixture SYNTHETIC_BARE_DIR` (or ARM equivalent).
   Its test barriers are never linked into the HTTP host. This is not a joint
   atomic SQLite/filesystem commit or a power-cut guarantee.

At most 1 MiB incoming PACK + 2052 command bytes, 128 incoming/reachable
objects, 64 KiB/object, 1 MiB canonical graph and 2 MiB export PACK. Loose
retention bounded to 512 objects and 8 MiB. Linux `O_TMPFILE`, `/proc`,
durable fsync and trusted same-UID fixture paths are prerequisites; this is not
a hostile local-UID sandbox. One sequential listener. Fetch sends a complete
bounded pack; explicit v2 falls back to v0.

See [provenance](PROVENANCE.md), [test evidence](EVIDENCE.md) and
[Russian introduction](README.ru.md).
