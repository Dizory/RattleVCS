# Forge 0.29 write-PAT fence and one-shot CAS lab

This is a **synthetic readiness check**, not a new Forge server, production
write endpoint or authorization migration. The frozen read-only package is
unchanged. Real stock Git commands create and check the disposable bare repo;
the Rust/Rattle runtime does not invoke Git, start HTTP, or ingest packs.
There is no password fallback. The Python QA driver imports the **unchanged**
0.29 Store only as a differential oracle and fixture authority.

The exact schema-6 comparison comes from public Forge 0.29. Its unchanged
forge_auth.py SHA-256 is
18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283.
The Rattle policy provides the fixed ACL and PAT SELECT statements and
evaluates repo, user, role, grant, exact **write** scope, creation and expiry.
Rust anchors storage, binds/reads the typed SQLite results, and uses installed
standard OpenSSL EVP and CRYPTO_memcmp for the existing PAT digest.
No crypto or credential protocol changed.

- Owner may write to an existing repo when the exact scoped **write** PAT is
  active. A global writer additionally needs an explicit **contributor**
  grant. Viewer, reader (even with a contributor row), read-scope PAT,
  expired/future/revoked PAT and mismatched repo/user cannot publish.
- Baseline revocation behavior stays the same. Removing a non-owner's grant
  removes their PATs for that repo; setting viewer removes write PATs.
  The lab changes no auth rows during publication. Its single authorized
  attempt is not a replacement for quotas, token issuance or normal
  retention rules.
- The crate's preliminary permit_write_fixture is only an independent
  authorization snapshot. It does **not** authorize later writes. The
  final publish_fixture takes already verified expected old and candidate
  new 20-byte Git IDs and a caller's monotonic deadline. It refuses a
  tuple different from the protected, pre-enrolled plan; there is no
  arbitrary path/ref/callback API.

## Scope and fixture preparation

The fixture is one canonical absolute private bare root, refs and refs/heads
all mode 0700, with exact markers and an immutable one-shot plan:

| Protected file | Required content |
|---|---|
| .rv-ref-cas-fixture | Rattle synthetic branch publication v1 followed by LF |
| .rv-write-fence-fixture | Rattle synthetic single-repo write fence v1 followed by LF |
| .rv-write-plan-v1 | exactly two distinct nonzero lowercase 40-hex IDs, expected old first, each with LF |
| .rv-write-repo-lock | empty regular file mode 0600 |

The only permitted slug is push-demo; the only changed ref is refs/heads/main.
The exact schema fixture database is the operator's separate private auth
directory, not selected by a network request. The operator must bind this
trusted DB+root pairing and protect it from independent uncoordinated writers.
In QA the manifest enrolls existing stock Git commits and independently
checks that new descends from old. The crate does not validate/install Git
objects itself or update a plan from a proposed push.

## Fence, intent and crash boundary

1. Acquire the fixture's exclusive repo guard. Open the canonical protected
   auth path; no new auth DB can be created by this operation. Acquire
   SQLite BEGIN IMMEDIATE with a short busy timeout. Verify exact schema
   and evaluate current ACL/PAT via the Rattle policy. Cooperative revokers
   cannot acquire SQLite write intent now.
2. On allow, exclusively create the **one** anchored main.lock. Verify
   old main bytes and physical inode; write the approved candidate and
   fsync its file and directory. Persist a separate root intent with
   old/new IDs and exact old/staged device+inode; fsync it and root.
3. Re-evaluate the bounded Rattle decision from the still-current SQLite
   transaction, including a fresh expiry clock check. Reopen/recheck
   descriptor identities, old inode+OID, staged inode+OID and exact
   intent. Rename main.lock to main **in the process owning SQLite**;
   fsync the containing directory and check the actual landed inode.
   Only then release SQLite and the repo guard. A Rattle subprocess can
   never rename, so killing the parent does not leave an unfenced writer.
4. A clean denial before staging leaves no ref/intent changes. If
   rechecking under the fence finds an expired token before rename, remove
   only the proven own staging/intent instead of publishing. Other
   failures after staging may deliberately leave an offline receipt
   rather than permit a blind retry.

Lock order for the combined lab is repo guard → SQLite writer → filesystem
main.lock. There is no network I/O, PACK work or bulk object hashing under the
write fence. Ref CAS means compare under these Linux file/SQLite locks plus
atomic rename, not an atomic conditional-rename syscall against arbitrary
same-UID writers. The fence excludes cooperating SQLite revocation and
grant mutations through visibility/fsync. Monotonic deadlines and fresh
wall-clock checks bound readiness; a scheduler or the kernel can still
stall between the last expiry check and the filesystem call. Blocking
fsync cannot be reliably preempted using a userspace deadline. No clock or
storage-hard-power-loss guarantee is claimed.

**Not a two-store transaction.** SQLite has no writes in this scope. Commit
of the protected auth transaction and filesystem durability are separate
events. On error after rename attempt, do not retry automatically or infer
success from equality to the desired tip. The isolated inspect-fixture
command takes the same repo guard, confirms exact inode plus bytes and intent,
and synchronizes the actual ref directory before reporting published.
A witnessed intact main.lock plus original main instead means *prepared,
not published*, requiring explicit offline cleanup after confirming the
writer is dead. Same new bytes on another inode, missing/foreign/partial
intent, or post-attempt ambiguity is unknown, and this package supplies no
automatic replay or destructive cleanup. Before extending beyond a one-shot
fixture, design a durable operation ID ledger, sufficient object retention,
startup recovery, and repo/ACL transaction integration.

## Build and proof

Build Rattle with build-policy.sh and its externally verified compiler
distribution; build the host with pinned Rust 1.85.1 plus installed vetted
SQLite >=3.46.1/OpenSSL 3. RV_SQLITE_LIB and RV_OPENSSL_CRYPTO_LIB may point to
fixed absolute build-time libraries. Set RV_WRITE_POLICY to the canonical
trusted installed Rattle guest; RV_WRITE_POLICY_QEMU is an optional canonical
trusted qemu-x86_64. No values originate from a request.

- Production-like fixture builds omit qa-hooks. The verification binary
  adds qa-hooks solely for deterministic process parking. Neither can act on
  an unmarked root. Use the parent README's build and verify scripts (this
  source directory shares the pinned public read lab's exact schema SQL),
  examples/pinned_pair.rs and qa/fence.py.
- Native CLI check-write-pat accepts the existing RVACL1 frame (test policy
  probe; ordinary invalid credentials only deny). publish-fixture takes
  auth path and bare fixture path and uses the pre-enrolled plan; a
  successful response is PUBLISHED_DURABLE only after directory fsync.
  inspect-fixture takes only the fixture path.
- On exact public 0.29 fixtures, QA compares 95 write-policy cases per mode,
  including existing credential mismatch, lost grant/role, expiry during
  the prepared fence and revocation. Actual stock Git CAS is followed by
  strict fsck; explicit expected-old/new mismatches and foreign main.lock
  are checked. An independent SQLite writer sees SQLITE_BUSY before and
  after rename while the owning process is alive. Actual killed processes
  demonstrate both receipt outcomes, and same desired bytes on a different
  inode cannot stand in for proof. This is a process-crash experiment,
  not a hard-power-loss or physical device test.
- The AArch64 GNU Rust build uses separately verified Debian ARM64
  SQLite/OpenSSL/glibc. Native Rattle is x86-64. Testing that configuration
  under nested QEMU is not Alpine/musl/phone production qualification.

All generated accounts, PATs, files, repositories and crash fixtures are
disposable. This source archive includes neither compilations nor live
logs, binaries, data, runtimes, private paths or credentials.
