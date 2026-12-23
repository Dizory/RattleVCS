## Independent SQLite lock test on physical ARM64

A fenced, one-shot process on physical ARM64 exited successfully using a newly created synthetic database. With one SQLite connection holding a read snapshot or reserved writer transaction, four sibling threads repeatedly revalidated, constructed and dropped the corrected file-witness implementation. An independent SQLite process could not commit or reserve a write prematurely; it could write after the first connection committed. Across 384 checks, the final integrity_check reported ok. No production mounts, account credentials or external network were used.

This exercises the corrected read-only Git host's SQLite file-witness code compiled into a GNU AArch64 probe. It is not a test of the static musl HTTP process, push authorization, or all writers. It is not a production cutover instruction.

See [the public functional test](../sqlite-auth-witness/) for the transaction schedule, [the public read-only host](../../smart-http-readonly/) for its implementation, and [the receipt](receipt.json) for the tested artifact hashes and scope. The technical staging container's no-proof readiness was not treated as evidence. Only the separate isolated one-shot's successful exit and final marker count. This records no public endpoint, hardware identity or user data.
