# Physical ARM64 smoke: reusable Smart HTTP fast-forwards

> Historical hardware observation. This image predates the [SQLite lock-preservation correction](../sqlite-auth-witness/); its result does not validate the corrected source or any live deployment.

The operator confirmed the one-shot job on a physical ARM64 Linux node
through Dokploy. The inert image had first reported readiness without
running the test; the operator stopped it before the isolated one-shot
job. The latter produced this sanitized marker and exited 0:

    RATTLE_ARM64_REUSABLE_PUSH_JOB_PASS ff=3 race_one=yes rebase=yes restart_after_ack=yes receipts=5 clone_fetch=yes strict_fsck=yes read_denied=yes revoked_denied=yes tmpfs_clean=yes

The test used disposable synthetic credentials and a regular single-main
repository in private tmpfs. Three new fast-forward commits were accepted.
Two distinct sibling proposals raced; exactly one progressed, and the
other fetched, rebased and then advanced. The test preserved five
publication receipts across a process restart after acknowledgement.
Stock Git clone, fetch and strict fsck passed; reader push and revoked PAT
push were refused. The test removed its temporary workspace. This does
not assert secure memory erasure or power-loss durability.

Tested stage ZIP SHA-256:
53c2a6f4a1d50cd9c55665001048aa488931a219d68b300cf0aa12f76389e377.
The tested host source receipt SHA-256:
78e3621642db41b1150a7373ddcc6a7a8a1682c9edc2b2b9efb6d4c2cc00e257.

This physical run is distinct from nested emulation and from the earlier
single-pair or read-only checks. It is evidence only for this reusable
[ordinary main fixture](../../smart-http-reusable-ff/), not named writes,
packed objects, performance at scale, or a deployed production route.
No host identifier, logs, credentials, state, executables or packages are
included. This addendum changes no existing experiment manifest.
