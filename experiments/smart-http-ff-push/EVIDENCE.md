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
