# Experimental acceptance boundary

This source cut is deliberately smaller than a Forge replacement. The
metadata lab and the branch bridge are two **separate harnesses**, not a
combined native host taking Git traffic. The TLS FFI fixture is separate
evidence. None changes the public 0.29 source, a deployment image, auth
schema, operator settings or network service.

## Verified design boundaries

- Metadata reads are anchored to a locally selected, synthetic marker and
  mode-0700 fixture. It accepts only a bounded loose Git subset plus an exact
  pinned ref, with identity/size checks and a same-ref recheck before
  response. Git content decoding goes through the local source-built Rattle
  helper, whose open file is checked against the bytes embedded at host
  build time. Rust does not supply a second Git decoder.
- The served lab endpoint is finite, read-only and loopback-only. A marker
  is **not** authentication; any process which can reach the local loopback
  socket may request the synthetic fixture. Do not run this on a shared
  untrusted host or behind a proxy. The roughly 60-second acceptance window
  does not cancel a final in-flight bounded request.
- The branch protocol passes only typed labels and bounded inventory. A
  positive result is not authorization; AF_UNIX here is an unnamed local
  pair, not a daemon or filesystem socket. Current executable checks assume
  an operator-controlled, immutable installation. Before accepting an
  executable from a writable installation, a real integration would need
  execution from a verified held descriptor and an enforced hostile-UID
  model, not just a pre-spawn pathname/inode check. Do not expose that
  configuration to requests or repository text.
- The TLS lab verifies peers using ordinary system OpenSSL. It is not the
  metadata service’s TLS and does not establish production endpoint
  behavior, concurrency, load, browser compatibility or TLS/PKI policy.
- The native and Rust build paths are pinned but not declared bitwise
  reproducible across directories or OS linkers. No compiled output belongs
  in this public experiment. Python and stock Git are test oracles here;
  Python remains required by the actual Forge runtime.

## Before production integration

Use a supported transport and make explicit the service identity, exact
repository ACL, credential revocation, existing storage and publication
journal semantics, trustworthy immutable workers, and no local-proxy
assumption. Reuse qualified TLS/SQL libraries rather than implementing a
cryptographic protocol. Demonstrate exact behavior on both sides of a
tested rollback without stale grants, demonstrated error/restart handling
and actual ARM64 target testing. Follow the public project's Rattle-first
ADR and Rust fallback rule. Passing this lab does not meet those gates.
