# Independent rehearsal

Test inputs were the exact detached public Forge 0.29 Git tree
`3c1142759fdb72b24eb1f17cc5230df10b5941af` and the three source pins in
`SOURCE-ORIGIN.tsv`. No private release ELF, real repository, real SQLite
file, runtime credential, Internet endpoint or externally executed provider
was used.

| Check | Native AMD64 | Actual AArch64 executables in nested QEMU |
|---|---|---|
| Source build: all 5 public Rattle helpers and new Rattle wire/PAT workers | Pass | Same newly built x86-64 Rattle guests in real ARM-host QEMU |
| Rust Smart HTTP host and PAT adapter | Pass | Pass; static musl host and GNU/glibc adapter with ARM SQLite/OpenSSL |
| Exact schema-6 Forge 0.29 PAT/ACL comparison | 69 cases pass | 69 cases pass |
| Live HTTP path, stock Git 2.56.1 | 21 checked HTTP outcomes; clone requesting v0/v1/v2 and real advancing fetch | Same |
| Fetched binary and text, object graph and source invariance | Match, `git fsck --strict --full` passes; original repository and unmodified test database checked | Same |

Explicit v2 request has a byte-identical v0 advertisement, not actual
protocol v2. Pass includes foreign PAT, wrong identity, invalid/expired PAT,
a previously valid grant removed between GET and POST, revoked PAT with
restored grant still denied, stale commit pin, no receive endpoint and
valid Forge password rejected on this PAT-only path. On fetch the fixture
moves `main` offline, restarts the host pinned to the actual new tip and
checks the received second commit, binary bytes, complete reachable history
and unchanged source object inventory. That is not in-process re-pinning.

Separate **wire-only** comparison with the exact released Python wire
oracle: 4 advertisements, 9 accepted plans, 2 correctly denied wants and
25 refused malformed/out-of-profile plans. Stock Git native loopback matches
the old wire response during v0/v1/v2-request discovery and advancing fetch;
strict fsck on resulting clones passes. In that different 117-object
wire fixture, the advancing full pack remains full despite 38 `have`
lines across rounds. An unborn fixture produces an advertisement without a
POST in this wire comparison only; the actual Rust host requires a genuine
pinned commit. The wire oracle is QA-only, not part of runtime.

The tools verified the pinned Rattle archive and installed distribution,
130 Rust install/toolchain files and both signed Debian package indexes
before building. Cross-run packages were provided offline. The build retained
the public 0.29 narrow proof check; the complete guests, HTTP/PAT integration
and operating system are not formally proved. No physical ARM host, mobile
device, production isolation, TLS, Docker image, real credential storage
migration or write integration was tested or is supported here.
