# Independent source-build rehearsal

The base was the exact public Forge 0.29 detached source plus the independently
pinned Smart read-only source. The latter built all five original Rattle guests,
the two read experiment guests and both Rust PAT checks from source. This lab
rebuilt the receive-plan and write-policy Rattle guests and the Smart write host
and independent fence CLI from reviewed sources. All nine build products selected
for embedding across the two architectures are fixed by one fresh manifest;
there are no published or historical binaries. Signed Debian information, tool
and FFI package bytes, QEMU architecture and exact Rust/Rattle inputs were
checked before running.

| Check | Native AMD64 | Real AArch64 GNU Linux binaries in nested QEMU |
|---|---|---|
| Actual stock Git 2.56.1 loopback | Pass | Pass |
| One enrolled FF push, fetch into an earlier clone, binary and strict fsck | Pass | Pass; same golden ref/OID and binary content |
| Two simultaneous stock clients for the identical plan | One published; the other stale/refused | Same |
| Repeated Git push after publication | Up-to-date; no second publication and exact receipt inode unchanged | Same |
| Existing Forge 0.29 write PAT/ACL oracle (separate CLI) | 95 cases | 95 cases |
| SQLite revocation writer competing at intent and after rename | Fenced | Fenced |
| Actual killed independent writer at both sides of rename | Exact outcomes distinguished; same-bytes different inode not credited | Same |

Other integrated refusals include a read-only or wrong-repo write PAT,
revocation and grant removal between discovery/POST, stale expected tip or
external ref change, ref deletion/other ref, pre-enrolled divergent history
and injected extra object. Existing clone's fetch after a refused update
still resolves the already published golden ref. Golden proof compares source
tree/object material and binary bytes with stock Git from a synthetic fixture;
it does not test a real account, repository or customer deployment.

Separate native receive planner review: two valid advertisements, two
wrong-pin refusal cases, four valid plans and 29 refused boundary/profile
cases matched the tested contract, with stock Git and existing public 0.29
read helpers. That preview **never** reports a write success and leaves the
synthetic repository unchanged. The full read and write HTTP runtime never
uses the Python receive oracle.

Concurrent-client evidence proves a single successful publication in the
intentionally sequential host; it is not a parallel-writer throughput test.
Only the independent CLI, using the same fenced publication function, was
killed during its deterministic test barriers. Those hooks were absent from
both integrated HTTP executables. No physical ARM device, power cut,
hard-storage-failure recovery, TLS/public exposure or application rollout was
tested. Released Forge is unchanged.

## Physical ARM64: constrained single-pair push pilot

The operator ran the one-shot Docker proof on a physical ARM64 phone. First, the separate status-only image reported ready; that was **not** counted as the test. A second, disposable container completed with exit code **0** and this marker:

```text
RATTLE_ARM64_SMART_PUSH_SMOKE_PASS arm64_elf=yes preclone=yes stock_ff_push=yes fetch_changed=yes postclone=yes fsck=yes read_pat_denied=yes revoked_pat_denied=yes receipt_once=yes isolated=yes
```

The verified Dockerfile Drop archive was 4,580,518 bytes, SHA-256 `bbad60902e5fb55b78afaa27e19a5bdc27d9d20604d0b0f115191263ec4a10bf`. The test used native ARM code for the Rust host and stock Debian Git; the x86-64 Rattle guests used QEMU **on that ARM device**. With only loopback and private tmpfs, no live repository volume, public port, domain or production credential, a fresh clone read the old commit, a scoped writer pushed the enrolled fast-forward, and both fetch and a fresh clone matched the updated contents. Strict `git fsck`, rejection of a read-only/revoked writer and the single durable receipt were checked.

This hardware evidence covers the **one pre-enrolled old→new pair** tested by this experiment. It does not validate reusable arbitrary future commits, named-branch writes, packed-base updates, production integration, sustained load, or the separate read-only image. No service at a public URL was changed by this proof.
