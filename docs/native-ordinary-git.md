# Native ordinary Git profile

The enrolled Rust owner serves this profile over smart HTTP. It accepts a stock SHA-1 Git client and handles object reads, PACK v2/IDX v2 parsing, fast-forward checks and publication in process. Filesystem custody, repository grants, the protected write journal and supervised restart continue to use their existing owner fences. Python and the stock `git` executable are used by the local acceptance fixture.

| Limit | Ordinary Git profile |
| --- | ---: |
| Reachable objects, across all advertised branch tips | 32,768 |
| Aggregate canonical graph, including object headers and framing | 128 MiB |
| Entries per tree | 8,192, subject to the 1 MiB metadata limit |
| One file's blob body | 8 MiB |
| One commit or tree, including its canonical object header | 1 MiB |
| Incoming PACK v2 | 32 MiB plus its 20-byte trailer, up to 32,768 objects |
| Outgoing no-delta PACK v2 with individually compressed entries | 129 MiB |
| Retained objects, including unreachable loose objects and packed objects | 65,536, up to 256 MiB of repository object storage |
| Existing validated pack pairs | 4, up to 16 MiB plus trailer per pack, 32 MiB in total for packs and indexes, and 1 MiB for the auxiliary files |
| Git publications, PR publications and aborted intents in one journal | 4,096 transactions |
| Branches | 128 |
| Published release tags advertised for fetch | 256 |

The object walk uses an explicit bounded queue, including for commits and nested trees. The browser keeps a 128 KiB text preview limit, its existing display windows and 64-component path limit. Three-way merge retains its own limits for the number of expanded paths, conflicts and rendered text. The publication journal retains every intent and terminal file. This keeps the original inode witnesses, receipt names and 32-review-version limit per pull request. The previous binary can verify at most 512 transactions in a journal. After crossing that boundary, use the upgraded owner and matching offline inspector.

On receive, reference deltas can use objects in the incoming pack or objects already verified as reachable from this repository's current branch tips. The owner verifies the candidate graph and ancestry before installation and checks the physical identities again under the write fence before publishing. On upload, only an advertised tip may be wanted. A client's `have` suppresses objects only when the server finds that commit in the wanted closure. The response is still a complete non-thin PACK for its selected objects. The packed reader verifies the pack and index once for each bounded immutable operation snapshot, and charges individual reads for compressed and inflated delta data.

The profile keeps fast-forward writes to one branch per request, including creation of an approved branch. It serves directories, regular blobs and executable blobs. Eligible loose branches support [guarded deletion](native-branch-deletion.md). Tag writes, symlinks, submodules, history rewrites, shallow fetch, filtering and Git protocol v2 are outside this profile. Use the existing LFS lane for files beyond the ordinary blob limit. The Classic and Large Git lanes retain their separate contracts. The enrolled legacy fixture still requires its original first-commit transition. A new named ordinary repository can accept a full initial `main` history within the ordinary bounds.

Published stable and preview releases appear as lightweight, read-only `refs/tags/<version>` entries in upload-pack. Each tag points to the exact commit pinned at publication while that commit remains reachable from the recorded branch. Drafts never appear in Git. These entries are projected from the release catalogue and require the repository's existing Git read grant. The owner creates no tag files, and receive-pack continues to accept branch updates only, subject to any branch rules. Stock clients can clone using `--branch <version>` or fetch an exact release tag.

Existing loose objects, packs, refs and receipt files keep their formats. Once a repository uses the new bounds, an older native build can refuse its state. Before using the higher bounds, preserve a coordinated stopped-state backup of the forge, auth database and journal. Rehearse restore on copies, with the original service stopped and credentials revalidated against current authorizations. Preserve the journal and its inode witnesses. Restore a matching pre-upgrade backup if rollback to an older binary is required.

## Check an existing repository locally

Run `python3 -IB scripts/check-forge-import.py /path/to/your/checkout` with
stock Git on the client. The default revision is HEAD. Select a different
local branch with `--revision branch-name` and add `--json` for automation.
The helper measures reachable objects, checks historical modes and names,
and creates a candidate PACK in memory. It does not update refs, contact a
remote, read a Forge token or run on the Forge server. Use a complete clone.

On Linux, build `rv` with `cargo build --manifest-path rust/Cargo.toml --release --frozen -p rv-cli`
and pass `--rv rust/target/release/rv` to the helper. The native reader checks
the candidate PACK, rejects missing and extraneous objects and reports likely
LFS pointers. To use the native check directly in a POSIX shell, run

```sh
tip=$(git rev-parse --verify 'HEAD^{commit}') &&
    printf '%s\n' "$tip" | git pack-objects --stdout --revs --delta-base-offset |
    rv forge check-import "$tip"
```

The check targets a new empty repository with one initial branch. A later
push may use different compression. It must still satisfy the server's live
permissions, quotas, branch rules and timeouts. LFS objects require their
own transfer. Additional branches and release tags are outside this check.

## Acceptance fixture

The optional `--extended` fixture adds 6,500 unique paths and two 8 MiB incompressible files. It exercises more than 8,192 objects and an incoming PACK above 16 MiB. The transport compresses individual objects while walking the graph. The original size limit is charged before compression. Export uses stored blocks when compression would expand a member.

Run `scripts/verify-native-git-scale.py` on a fresh isolated native supervisor and edge fixture, with the synthetic owner password on stdin and a private work directory. Pass `--bundle` to include a local SHA-1 source history. The fixture pushes 36 sequential commits, a tree with 2,100 entries, a path 40 directories deep, and an incompressible 1.5 MiB blob. It clones, edits and pushes the blob, tests negotiated fetch of exactly three new objects, and checks that a forced rewind and an oversized blob leave the branch at its verified tip. It uses `git fsck --strict --full` after clone and fetch and opens a pinned pull request in the browser. After a verified stop and restart, rerun with the same work directory and `--restart` to check the tip, `fsck` from a fresh clone, and the persisted pull request.

Run `scripts/verify-native-release-tags.py` on a fresh isolated owner fixture to exercise draft visibility, stable and preview tags, branch advancement, protection, refused tag writes, and stock clone and fetch with strict `fsck`. The `--restart` pass verifies the same pinned commits after stopping and reopening the application.

Run `scripts/verify-native-journal-scale.py first` with a fresh private work directory and the synthetic bare repository path in the isolated native supervisor fixture. It performs 520 consecutive stock pushes, retains a fork review opened before the old limit, and publishes a squash and archived branch above that limit. The `restart` phase verifies both reviews and the exact Git state. An optional `legacy` phase runs on the older owner and writes a small Git history to the same repository before the upgrade.

## Larger repository imports

The graph cap charges canonical bytes for every distinct reachable object, across the full admitted history. A small compressed pack can contain a graph over the 128 MiB limit. Splitting a push can help with the 32 MiB request cap, while each resulting graph still has to fit. The cold copy path accepts an already enrolled Forge repository with validated pack pairs. Each indexed pack is limited to 16 MiB plus its trailer, and the total for the four pack pairs is 32 MiB. An indexed pack can also hit the 1 MiB index limit independently of its compressed bytes. The browser's repository ZIP and automation snapshot use their own 16,384-file and 64 MiB limits.

An ordinary receive loads the previous reachable graph for ancestry verification and admitted external delta bases. The native pack decoder can hold inflated delta programs and reconstructed objects in memory. The quarantine also retains encoded loose objects and their canonical bytes until publication. Upload compresses objects while walking the graph, then holds the output pack in memory. The owner checks the physical identities and graph again under the publish barrier. Increasing the graph and pack caps together also increases memory peaks and graph-walk time at these stages.

On an isolated Linux x86-64 fixture, `scripts/verify-native-git-scale.py --graph-boundary` pushed 120 MiB of unique incompressible blobs in five batches, cloned the exact data and ran strict `fsck`. The full clone and integrity check took 13.11 seconds. The owner left the tip in place when the next valid blob would exceed the 128 MiB graph cap and when a separate push attempted more than 32,768 reachable objects. Sampled aggregate RSS peaked at 277 MiB for the native supervisor and its descendants. This measurement excludes client memory, filesystem cache and tmpfs storage. Qualification for a 3.6 GiB server without swap needs the total container memory peak with disk-backed work areas and representative concurrent traffic.

An incremental import path can spool incoming and outgoing packs on disk, keep the index and graph links bounded in memory, and resolve individual deltas from verified file ranges with a bounded cache. A separate verified transition is needed to change packed storage of an enrolled repository. Each receipt carries the pack-set pin, so an ordinary `git gc` or `git repack` on an active store invalidates that witness even when every Git object ID and ref stays the same. A storage transition has to preserve earlier pins and the evidence needed to verify their receipts, and demonstrate clean handback and restart before adopting the new packing.
