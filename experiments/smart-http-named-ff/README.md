# Local Smart HTTP FF for named branches

> Rebuild from the corrected source before running this fixture. Older artifacts and hardware observations are historical and do not validate this correction. The O_PATH/statx witness leaves data descriptors to SQLite and requires a Linux kernel/filesystem that provide a trustworthy mount ID via statx or procfs. This remains a synthetic fixture, not a production rollout.

A source-only development experiment. It builds on the existing
[reusable main FF experiment](../smart-http-reusable-ff): its shared code
is not vendored again. The checked materializer stages the matching
public sources, applies [the named overlay](NAMED-OVERLAY.patch), and
validates every resulting file. The test checkout, compiler output,
SQLite state and temporary credentials are outside the source tree.
No shipping runtime, public route, Dokploy change or GitHub operation
is requested or performed by these scripts.

- Rattle verifies the branch grammar and the RNR1 snapshot and parses
  upload/wants and receive proposals. The Rust host and same-process
  writer independently authorize and publish only to a selected named
  branch after checking live repo-bound PAT/ACL and expected old state.
  The plan is not authorization. Main remains read-only in this fixture.
- Create is allowed only at a verified reachable commit (including an
  ancestor without its own advertised tip); create cannot introduce new
  packed objects in the same request. Existing named updates require
  fast-forward. No delete, divergence overwrite, tag or multi-ref write.
  Flat packed refs can be shadowed by checked loose refs without touching
  the packed-refs file. This is not packed-object or git-gc support:
  the existing backing object store must use loose objects.
- Ordinary v0/v1 clone/fetch works on branch tips; a v2 request receives
  v0 fallback. Fetch sends the full requested closure, not an incremental
  pack. Supported bounds include at most 128 published branches/objects
  per relevant graph, 1,280 physical namespace records, 64 KiB per object,
  1 MiB incoming pack / raw graph budget, and 32 ledger generations.
- HTTP success follows verified durable ref/receipt publication, not
  receipt creation alone. Negative, duplicate, stale and raced requests
  do not overwrite an unrelated ref. Controlled interruption tests
  exercise the detected old/prepared and exact landed cases without
  guessing in ambiguous states. They do not prove power-loss durability.

## Build / verify offline

Use a pristine detached public Forge 0.29 reference tree
3c1142759fdb72b24eb1f17cc5230df10b5941af, not the combined source tree as
the oracle. The parent build scripts describe the pinned Rattle compiler,
Rust/Cargo 1.85.1, system SQLite/OpenSSL and optional signed AArch64 package
cache. Provide their existing RATTLE_HOME, RV_RATTLE_ARCHIVE, RV_RUST_HOME
and RV_RUST_DIST variables. No Cargo registry download is needed.

    scripts/build.sh /abs/detached-public-029 /abs/new-build-output
    scripts/verify.sh /abs/detached-public-029 /abs/new-build-output

For the optional nested ARM test, append the parent build's local
AMD64_INDEX ARM64_INDEX DEBS arguments to build.sh. Tests use real stock Git
and disposable loopback repos. The immutable release inputs and evidence
are tracked in PROVENANCE.md. No binaries or credentials are shipped here.

[Русская версия](README.ru.md)
