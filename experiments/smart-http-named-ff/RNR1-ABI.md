# Native named-branch wire planning

MIT source-only Rattle pilot. One host-supplied, immutable, branch-only
snapshot per invocation. No filesystem or socket access, account
checks, publication, provider calls or deployment changes. This does
not replace the frozen single-ref read host or the separate FF write
fixture.

Uses the unmodified existing Rattle branch-policy source for short/wire
branch name validation and prefix collisions (SHA-256
8e4a38caeebbe230f3f288142cd8f1634350e2fe5d8e5c2209a2f6ba6f836b57).
Names are the Forge subset, not every name accepted by stock Git:
case-sensitive ASCII, up to eight components through a slash,
1 to 64 characters per component, at most 192 bytes in all, initial
alphanumeric in each component, then alphanumeric/underscore/hyphen,
and no whole-name HEAD. The host is responsible for canonical
HEAD → refs/heads/main, safe root descriptors, actual identities,
mounts, locking and consistent collection. An empty map is unborn;
any populated input must include main. SHA-1 Git object IDs here are
lexically checked lowercase 40-hex wire identifiers.

## Input (V1)

Exactly one argv verb, no credentials or paths. Standard input:

    ASCII RNR1 | snapshot-byte-count:u32 BE | snapshot bytes | Git body, if planning

Snapshot is 8..278,528 bytes (the size excludes this 8-byte framing).
It begins with four u16 big-endian counts in this order:

1. Packed refs, 0..128, flat branch names only as supported by
   existing Forge ordinary packed-ref parsing.
2. Loose refs, 0..128; nested names allowed.
3. Physical namespace directories below refs/heads, 0..1280.
4. Observed lock stems in those directories, 0..1280. A stem omits the
   literal .lock suffix and is not an advertised ref.

Each bucket is strictly ascending by name bytes, unique. Its records
have a nonzero u16 big-endian short-name length and that many name bytes.
Ref records append exactly 40 ASCII OID bytes. Directory and lock
records append no OID. Ref targets are nonzero. Namespaces must include
all parents of nested loose refs, directories and lock stems; for a
directory the remaining budget must permit at least one child component.
Effective refs are the packed/loose merge, with loose overriding an
identically named packed ref. At most 128 active refs and at most 1280
loose files plus directory and lock entries. A ref cannot equal a
directory or be the proper prefix of another ref. Ref creation cannot
occupy an existing directory or conflict with a visible lock. Reads can
still advertise a ref with its ordinary lock stem; ambiguous writes
decline until the host revalidates the namespace.

This format is not a packed-refs text reader and does not expose tags,
remote refs, aliases beginning at a different symbolic HEAD, or
packed nested branches. The caller must verify it is a branch-only
profile with the supported layout, not silently drop tags or
unsupported refs from an otherwise normal routed repository.

## Verbs and output

| Verb | Body after snapshot | stdout |
|---|---|---|
| advertise-upload-v0 | Absent | Complete upload-pack service advertisement, including prelude, flush, symref HEAD→main when populated, sorted branch rows and final flush |
| advertise-upload-v1 | Absent | Same with the version 1 pkt-line |
| advertise-receive | Absent | Complete v0 receive-pack advertisement, sorted branch rows; report-status, no-thin, ofs-delta and object-format=sha1 as in .29 ordinary |
| plan-upload | Raw decoded client pkt-lines | Internal RNU1, phase ASCII R or F, want count u16 BE, then count × 40 ASCII OIDs in first occurrence order |
| plan-receive | Raw decoded client request | Internal RNW1 plan below |

Advertisement is at most 32 KiB; an empty repo uses the usual
capabilities sentinel. v2 itself is not implemented. A stock client
requesting v2 can fall back to v0; the host selects one verb according
to trusted HTTP protocol negotiation. The receive capabilities match
the existing .29 ordinary backend; don't expose that advertisement
from a future host that cannot enforce those capabilities.

Upload accepts up to 256 KiB of control, 2,048 bytes per payload,
128 want lines and 4,096 have hints counting duplicates. It accepts the
single advertised symref capability only on the first want when HEAD
is present. Every want must be an OID published in this request's
effective branch snapshot. Haves never select or authorize an object.
A host sends exactly NAK for R; for F it sends NAK and an
independently staged full raw PACK of the union of the indicated
wanted closures. The binary RNU1 message is not itself Git wire data.
No ACK, multi_ack, thin-pack, incremental .24 or side band semantics
are implemented by this guest.

Receive accepts one command pkt-line of at most 2,048 bytes including
its header, then one exact flush and optional PACK. Accepts required
report-status, optional object-format=sha1 and optional quiet, with
no duplicate/unknown tokens. Nonzero changes only. When present PACK
is v2, at most 16 MiB + 20 bytes and at most 2,048 header entries;
an empty header-count PACK must be exactly 32 bytes. A missing PACK
or header-count zero is not evidence that the new object exists: host
must independently resolve and verify it. The guest streams/counts
length without interpreting object bytes or verifying any trailer.

    ASCII RNW1 | scope byte | flags byte | name length:u16 BE
    | short name | old OID:40 ASCII | new OID:40 ASCII
    | PACK offset:u32 BE | PACK bytes:u32 BE | PACK entry count:u32 BE

The result length is 100 + name-length bytes. The PACK offset is
relative to the first Git command pkt-line byte, not the RNR1
snapshot prefix. Valid flags: bit 0 mandatory for report-status,
bit 1 SHA-1 explicitly requested, bit 2 quiet requested.

- U means an existing branch whose expected old matched the effective
  snapshot. Host must check the *update* scope and prove old is an
  ancestor of new on the checked commit graph before publication.
- C means expected old was zero and an absent ref passed namespace,
  lock and cap checks. This requires the separately authorized
  *create* scope and a witnessed absent target. New non-main needs an
  already published main; first canonical main can be a C proposal
  only from an empty snapshot. Creation is not certified FF.
- No-op proposals, deletion, tags and multiple commands are refused.
  Force is not a protocol flag: a user-forced divergent update can
  still have a structurally valid U plan; it must be rejected by the
  host ancestry gate. An output plan is not an ACL grant.

Exit 2 means invalid frame, snapshot, syntax, shape, caps or bounds;
3 is an unadvertised want or expected-old mismatch; 4 is unsupported
receive policy/namespace/lock state. Nonzero exits emit no stdout;
early refusal can stop reading the input. Validate output signature,
length, flags and bounds before use. Enforce external read/deadline,
process and output limits. Stage request bytes privately and never
allow client input to select an actor, root or executable.

After independently validating PACK, object IDs, types, closure and
graph, recheck live scope, ref inode/namespace absence or equality
and the same authorized snapshot under the authoritative storage
guard. Use the durable compare/update protocol in the writer; only
that writer may acknowledge success. An ambiguous or lost response
after possible publication must not be retried blindly on stale old;
re-advertise and verify. No wire success, storage access, or
durability guarantee is provided here.

## This source-only public layer

Use the sibling native-host branch policy source and this experiment's
offline scripts. The wire contract above names an internal plan, not a
public filesystem API, service or authorization grant.
