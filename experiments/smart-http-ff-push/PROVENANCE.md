# Provenance

Public additive Git base
`5e015ec717c274346dbb770e928a552533083ced`
(commit `26ea7e2374f5e3b502635137a8b6c5523ddf9c69`) includes the previous
native and Smart read-only experiments. No files outside this new directory
change. The exact detached public Forge 0.29 source used for the native Git
closure and existing auth oracle has tree
`3c1142759fdb72b24eb1f17cc5230df10b5941af`. The independent Smart read
source manifest is
`e11878afb193e87ee5c426b0386d1fd144e8f0a766ce6e3b6eeefefcf4f8f756`.

`SOURCE-ORIGIN.tsv` records the independently fixed source inputs and per-file
hashes. The frozen push host was adapted only to link the adjacent writer
source and to embed fresh verified executable outputs instead of old bytes.
`HOST-RESULT.sha256` checks that applying this overlay to the exact shared
read source produces the intended postimage. The writer files are identical
in the original frozen host tar and independent writer ZIP. The identical
schema 6 SQL comes from the pinned read lab. The QA-only reference receive
fixture uses the freshly compiled public 0.29 guests.

First-party code is standard MIT. External Rust/Rattle compilers, Debian
GCC/libc/SQLite/OpenSSL, QEMU and Git retain their own license and notice
requirements; see the [read-only dependency
provenance](../smart-http-readonly/PROVENANCE.md). They are trusted local
inputs, not redistributed. No ELF, private key, deployment manifest, saved
database or customer state is supplied. Python is used in this experiment
only by its independent oracle and test harness, not runtime; the released
Forge runtime did not change.
