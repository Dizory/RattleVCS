# Independent local evidence

Rebuilt the consolidated file/history/issue source at frozen SHA-256
`30ee72c026aafe30c5b83e9cac1070cfc563966bb9047e7bc03964b612b104ea`.
Public adaptations changed only QA provisioning, local library selection
for the build and the Unicode notice/comment; the assembled native behavior
is that of the frozen source. All 12 native input module hashes were verified,
including the five exact public Git modules and shared branch grammar. Rattle
built a single native x86-64 HTTP executable plus the five separately rebuilt
0.29 Rattle Git guests for the independent reference. No binary from a prior
deployment archive, real account, old SQLite volume, or customer Git data.

| Actual local HTTP comparison | AMD64 native | Explicit x86-64 QEMU on AMD64 |
|---|---:|---:|
| Scoped repo info, branches, tree, file, first-parent history | 72 | 72 |
| Issues, comments, scalar JSON and pagination | 53 | 53 |
| Extra independent schema/audience/scope checks | 15 | 15 |

Parity was checked against the exact public 0.29 Python application served on
separate localhost HTTPS with a disposable certificate. Runtime candidate is
plain HTTP on loopback, not HTTPS. Both modes checked stock Git loose/packed
branch-pointer overrides, nested reachability/expected tips, Unicode filenames
and subjects, meaningful 128 KiB file preview boundary, invalid textual data,
and 20 entries selected from the longer first-parent history. Issues cover
newest-first and oldest-first paging with null vs typed scalar behavior,
wrong-scope/slug/audience, and open/closed issue data. Tests use generated
credentials and never require an exported one.

Deterministic in-flight credential revocations happened after protected
repo/issue work and before the final read authorization; both returned
401 without content. The extra fixtures show read scopes do not cross,
reject wrong repository or audience, reject application ID, user version or
catalog changes and succeed again after restoration. Repo/issue read calls
left the original database bytes unchanged before intentional schema tests.
This does not assert that permissions can recall bytes after the final check.

Unicode 15.0.0 offline regeneration matched all 711 ranges and 1,114,112
code-point positions. Attribution points to the actual Unicode 15 data and
separately retains Unicode License V3; no old Debian Unicode 10 notice or
raw Unicode Character Database copy is included.

Independent from hardware bring-up: no physical ARM target, native ARM binary,
non-loopback access, load/stress, live schema migration, hostile same-UID
security boundary, or production release. The Rattle target build is
whole-program and explicitly unproved.

## Collaboration increment

The new gates exercise 58 PR and 64 Discussion cases: open/closed/actual merged fast-forward receipt, independent scopes, typed JSON and pagination. They include hidden reply/topic, accepted answer, locked topics, and deterministic redaction between initial read and final response. The tests compare data and successful/denied statuses to the actual public .29 server, not hardcoded success outputs. New routes only read persisted results; they cannot create comments or merge.
