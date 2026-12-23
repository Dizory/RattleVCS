# Source-only named FF local evidence

A clean local source checkout was reconstructed from the parent-confirmed
public tree; the existing historic ordinary .29 tree
3c1142759fdb72b24eb1f17cc5230df10b5941af served as the exact reference.
The named hosts and generated guest inputs were rebuilt offline with the
pinned Rattle compiler and Rust 1.85.1. The public rebuild used stock Git
2.56.1 in isolated loopback with fresh synthetic fixtures only.

- **16/16** reference cases matched the ordinary named behavior: nested
  create/update and clone/fetch, exact return outcomes for wrong repo,
  read-only or revoked grants, D/F conflicts, deletion and divergence
  refusal, duplicate/no-op and exactly one concurrent sibling publication.
- Tests also verified main remained unchanged, a flat packed ref could be
  shadowed without replacing the packed inode, creation at a reachable
  ancestor that is not a separately advertised tip, and rejection of an
  unpublished creation root or new-object create.
- Existing receipts survived a killed host and restart. An
  pending nested creation remained blocked until an exact operator abort
  and true stock Git retry. An already-landed packed shadow was recovered
  at the same inode without replaying publication. Both repository and
  selected clean clone passed strict fsck.
- The predecessor independently passed a nested GNU Linux AArch64 stock
  test; this public replay independently rebuilt and ran native AMD64.
  No named-write phone run, power-loss guarantee or production route.
  The separate physical **read-only** ARM64 evidence does not extend to
  this named writer.

Structured observations and the specific synthetic Git reference values
are in EVIDENCE.json. Generated executables, credentials, local source
paths, state, data and service identifiers are excluded.
