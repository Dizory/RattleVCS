# SQLite lock preservation in the experimental Smart HTTP hosts

This is a defensive correction to the **synthetic** read-only, single-pair FF,
reusable main FF and named FF Smart HTTP source experiments. It does not change
the shipped Forge server, schema, protocols, privileges, policy guests,
production routes or rollout procedure. The independent direct-SQLite Rattle
REST read experiment does not use these Rust identity witnesses.

The authorization database is still anchored and rechecked. SQLite alone owns
its ordinary data descriptors. The host and writer identity witnesses instead
hold Linux O_PATH descriptors and use descriptor-relative, no-follow statx for
the directory and file identity, mount and safety attributes. A kernel or
filesystem without the required file attributes or a trustworthy mount ID is
refused. If statx provides no mount ID, the fallback uses procfs metadata for
the pinned O_PATH descriptor rather than opening data.
Synthetic fixture markers stay required; the witness verifies the marker inode
is not the authorization database before reopening it for content validation.
Private fixture directories, trusted same-UID operators and the established
publication/ACL constraints are unchanged. This does not establish support for
arbitrary live mount transitions or concurrent writers using another program's
publication lock.

Earlier compiler outputs, archived test images, and physical ARM64 observations
describe their historical runs only. They do not verify these corrected sources.
Build again from this corrected source tree; do not infer a production or ARM64
hardware certification.

## Independent acceptance

Use the public build instructions for the corrected named and reusable
experiments, giving each a new build output root and the same exact detached
public 0.29 oracle. From this directory run:

```sh
RUSTC=/abs/verified-rust/bin/rustc sh check-hosts.sh \
  /abs/named-build-output /abs/reusable-build-output
```

The test verifies checked source and embedded guest manifests; it
materializes the single-pair overlay and tests the actual host module in each
of the four variants. A second process runs real system SQLite in rollback
journal mode. During 384 concurrent identity rechecks and fresh witness
lifetimes, its commit must stay busy while the read transaction holds a
snapshot, and its write begin must stay busy during the write transaction.
After release both cases must commit, and the independent integrity check
must succeed. All state is created and deleted by the local test; no service
or real repository is used. This path is independent of the normal stock Git
tests, which remain in the respective experiments.

For the independent writer check, put the pinned Rust toolchain on PATH and run:

```sh
sh check-writers.sh /abs/detached-public-029 /abs/named-build-output
```

The check invokes each real authorization API twice under a held transaction
in the same process and requires an independent writer to remain busy until
commit. It covers the single-pair, reusable main and named writers, with a
disposable scoped PAT and the verified native policy guest.

[Русская версия](README.ru.md)
