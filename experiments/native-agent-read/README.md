# Rattle-native Agent READ experiment

One Rattle process serves nine read operations with native IPv4 loopback
HTTP, the established system SQLite/OpenSSL libraries, and the exact public
Forge 0.29 repository and authorization rules where covered by the fixtures.
No Python interpreter, Git subprocess or Python proxy is invoked by the
candidate at runtime. Python and stock Git are used only for the independent
synthetic oracle. This does **not** replace or change the deployed Forge.

| HTTP route under `/repos/<slug>/api/v1` | Required service scope | Data |
|---|---|---|
| GET root | `repo.read` (bit 1) | Private slug and current service actor |
| GET `/repo_branches` | `repo.read` | Ordinary branch names and tips |
| POST `/repo_browse` | `repo.read` | Named, reachable tree, bounded file preview and first-parent history with optional expected tip |
| POST `/issue_list` | `issue.read` (bit 32) | Descending issue numbers, bounded page, `next_before` |
| POST `/issue_get` | `issue.read` | Issue and ascending comment numbers, bounded page, `next_after` |
| POST `/pr_list`, `/pr_get` | `pr.read` (bit 128) | Paged PRs and comments, source and target, stored merge result |
| POST `/discussion_list`, `/discussion_get` | `discussion.read` (bit 2) | Filterable topics/categories, paged replies, accepted answer, lock and moderation state |

For compatibility as checked against Forge, the two GET views also accept an
empty JSON-object POST. The four scopes are independent. The only
audience is `forge-api`. No write/rotation route, MCP, Git transport, raw file
download, arbitrary OID access, Large Git, LFS or external
provider. Packed branch pointers are understood; objects must be loose. File preview
is at most 128 KiB, UTF‑8 text only; larger supported objects disclose limited
status, not partial bytes, and unsupported binary text is not returned.
History returns at most 20 first-parent commits and the sanitized first-line
subject derived from at most 256 input bytes, using the Unicode 15.0 projection.

## Offline rebuild and QA

Use unprivileged x86-64 Linux, the system compiler/linker, trusted SQLite
3.46.1 or newer and OpenSSL 3 libraries. Use the verified, already supplied
Rattle compiler distribution and the **exact detached public Forge 0.29**
source tree. You also need the sibling [native-host experiment](../native-host/README.md)
as a source directory. Five unchanged Git modules are reused directly from
public 0.29 and the branch grammar comes from the prior native experiment;
the build compares all module bytes against the frozen closure. No old binary
or private Forge ZIP is needed.

```sh
export RATTLE_HOME=/absolute/local/verified-rattleup
export RV_RATTLE_ARCHIVE=/absolute/local/pinned-rattleup.tar.zst
scripts/build.sh /absolute/public-029-source ../native-host /absolute/new-build-dir
scripts/verify.sh /absolute/public-029-source ../native-host /absolute/new-build-dir
# Optional fourth verify.sh argument: a vetted local x86-64 qemu-x86_64.
```

The build verifies the pinned compiler archive and its installed files, and
validates the distribution SQLite/OpenSSL shared-library names and x86-64
architecture. Set optional `RV_NATIVE_SQLITE` or `RV_NATIVE_CRYPTO` only
for the absolute paths of trusted libraries already resolvable by the host
loader. No downloads are performed. QA reconstructs an independent public 0.29
reference in a private temporary directory, with the five release Rattle Git
guests freshly rebuilt, a synthetic SQLite database, and a disposable loopback
TLS certificate. The new fixture itself uses plain loopback HTTP, not TLS.
Generated ELF, logs and keys are not source artifacts.

## Isolation and limits

- An exact 0700 test root and matching slug markers anchor the single
  repository. The ordinary ref and object walk uses bounded per-request work,
  validated names, open descriptors and mount/identity checks. There is no
  interpreting caller path strings as filesystem names or selecting a database.
- SQLite is opened read-only with `NOFOLLOW`, `query_only` and exact
  schema-6 application ID, version and catalog. Auth binds enrolled slug,
  `forge-api`, token digest, active expiry and issuer owner/session revision.
  Issue/PR/discussion query and access are in one read snapshot. After protected work the
  listener takes a fresh authorization snapshot before sending any result.
  The readiness-gated test revokes there and receives 401 without data.
  A revocation after that final decision cannot recall a started send.
- Strict JSON checks scalar types (no booleans/fractions as integer page
  arguments), control/UTF-8, depth and keys; only a cursor or the optional discussion category filter accepts null as
  “unset”. Pages are at most 50 rows. Request headers cap at 8 KiB, body at
  32 KiB. Tree content uses bounded metadata (1 MiB/object and 8 MiB aggregate
  loose read/inflate), paths up to 4,094 bytes/64 components and listing caps.
  One handler and 60-second accept window, up to 128 requests. These are not
  total OS-memory, blocking-disk or hard SQL-time guarantees.
- The DB file name is fixed, but no instance nonce or held SQLite file
  identity binds every fresh snapshot to an independently attested store. A discussion is re-read to apply moderation that finished before the final snapshot.
  This trusts the isolated test directory and the operator's same UID.
  No live auth volume, shared UID/tenant, monitoring proxy, public exposure,
  or production-compatibility claim. The explicit local QA stdin barrier
  is a fixture mode only, not an HTTP control.

See [Russian introduction](README.ru.md), [provenance](PROVENANCE.md)
and [local test evidence](EVIDENCE.md).
