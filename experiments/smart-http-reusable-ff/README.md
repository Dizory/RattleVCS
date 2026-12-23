# Repeated smart HTTP fast-forwards

> Rebuild from the corrected source before running this fixture. Older artifacts and hardware observations are historical and do not validate this correction. The O_PATH/statx witness leaves data descriptors to SQLite and requires a Linux kernel/filesystem that provide a trustworthy mount ID via statx or procfs. This remains a synthetic fixture, not a production rollout.

Unlike the sibling single-pair fixture, this server accepts new commits created after it starts. It uses stock Git clients against a disposable Forge schema-6 account database and one private bare repo with one existing loose `main` reference. The Rattle guests decide authorization, Git object validity and ancestry; a native Rust host mediates HTTP, SQLite locking and durable filesystem publication. No Python or system Git is executed by the candidate. QA uses both.

To build, first obtain the exact detached public 0.29 source tree and the offline Rust 1.85.1 / Rattle inputs described in [the read fixture](../smart-http-readonly/README.md). Keep both previous experiments beside this directory. Use a **new private directory outside the sources**:

    ./scripts/build.sh /path/to/detached-029 /tmp/new-reusable-build
    ./scripts/verify.sh /path/to/detached-029 /tmp/new-reusable-build

For the second architecture append the three signed Debian input paths described in the sibling read build. It rebuilds the earlier publicly pinned guest closure rather than trusting downloadable executables, verifies the same file set before compiling, checks the exact embedded programs when opening them at runtime and binds the writer independently to the rebuilt core's SHA-256. The ARM compiler target is GNU/Linux. A nested QEMU run is not physical hardware verification.

## What this checks

An ordinary scoped reader clones. Two writers advance the repository, including three commits made only after previous successful updates and a legitimate competing-writers race. One wins; the other uses stock `fetch`, `rebase` and a fresh push. A revoked token cannot fetch or push. The repository, a clean clone and an independently updated checkout pass strict `git fsck`. The client never reinstalls pre-enrolled future object IDs. Killing the host after a confirmed update preserves the reference and the per-generation receipt. Separate QA-only writer process stops before and after the actual reference rename; the normal HTTP host fails closed or reconciles only the exact witnessed publication on restart.

The 14-case .29 reference here compares functional outcomes, not thread schedules or incidental OIDs. Different timing between two permitted writers can choose a different winner. This fixture allows four concurrent requests, 32 retained generations and deliberately small object/storage bounds. No tags, arbitrary branches, forced update, delete, initial empty-repo push, many tenants, remote TLS ingress or production rollout are implied. Offline recovery is explicit (it must not silently overwrite another writer). The threat model trusts the dedicated operator, SQLite/filesystem and local isolated directories, not other processes with authority to rewrite their contents. No protection against malicious administrators or physical disk failure is claimed.

## Provenance

First-party files are MIT. SOURCE-ORIGIN.tsv traces imported source files to the separately archived reproducible writer/host. Public adaptation changes the guest embed location and the standalone writer's compiled-in reference core digest to the exact freshly rebuilt source artifact (not caller-chosen at runtime), and adds the offline scripts. Dependencies and their licenses stay in the public sibling source tools. No compiler distribution, stock Git executable, database, credentials, deployment domain or operational configuration is shipped. This experimental directory does not change the deployed Forge.
