# Public source lineage

- Additive base after the separate physical reusable-FF evidence:
  26064f94c0e8585c88b70e4bb04ab55356225f52. Existing REST, Git and MCP
  routes/files remain unchanged.
- Exact public ordinary Forge .29 source oracle:
  3c1142759fdb72b24eb1f17cc5230df10b5941af. The test recipe verifies this
  tree and rebuilds its native helpers, then copies only verified public
  source into a disposable reference fixture. No private release archive
  or persistent state is required.
- Sealed nine-read source receipt SHA-256
  6ab9608bd616af506beacd2213e3272445a5426479889f9545541e46dc707d37.
  SOURCE-ORIGIN.tsv pins selected source inputs before adapting the QA
  archive path to the existing public-oracle copier. The serving source
  bytes match that lab. RATTLE-CLOSURE.sha256 pins all compiled Rattle
  modules. First-party MIT; unchanged Unicode-data attribution is in the
  reused public REST source directory.
- Separate synthetic read-only bind receipts:
  SYNTHETIC-RO-CUTOVER-RECEIPTS.json. The referenced experiment used real
  kernel read-only binds and named synthetic repo opt-ins, with the
  original MCP service operating independently. This delta does not
  ship that harness, edge configuration, volume details, or deployment
  instructions. Those receipts are additional QA, not a live rollout.

  Later review found an unresolved application file-descriptor lifetime
  issue affecting native SQLite locking in the separate marker-free bind
  design. These are historical synthetic observations only; not an
  enabled or cleared configuration. See EVIDENCE.md before citing them.
