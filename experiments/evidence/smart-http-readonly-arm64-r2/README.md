# Physical ARM64 read-only Smart Git smoke: r2

> Historical hardware observation. This image predates the [SQLite lock-preservation correction](../sqlite-auth-witness/); its result does not validate the corrected source or any live deployment.

The operator confirmed successful execution on a physical ARM64 Linux
node through Dokploy, with the isolated one-shot job exiting 0. The
stage default was inert. The live host became ready before and after the
fixture-only ref change. Stock Git clone, fetch and strict fsck passed
through a synthetic read PAT. Receive/write was not enabled. No ports,
persistent repository mounts, real tokens or public routes were used.

The r1 test archive failed before LISTEN. A normal ZIP extraction could
omit its empty objects/info and objects/pack directories. The r2 probe
creates only missing empty directories in the new private tmpfs copy,
then refuses existing non-directory, unsafe or nonempty paths. The host
binary, seed and confinement profile were unchanged. The failure was
reproduced from the actual r1 ZIP under nested AArch64 emulation; that
emulation and the later physical r2 run are separate evidence.

The fixture operator confirmed the following sanitized outcome:

    before-ref-change: listen-ready
    after-ref-change:  listen-ready
    RATTLE_ARM64_SMART_READ_R2_PASS stock_git_clone=yes stock_git_fetch=yes fsck=yes pat_read=yes write=no isolated=yes
    exit: 0

Tested r2 stage ZIP SHA-256:
5e6c4d02618806e486db377adfd30e5c7def48b216549a6b9deeac2710df41ec.

This is scoped smoke evidence, not a production deployment or evidence of
write, named write, multi-push, performance at scale or portability to
all ARM64 kernels. No host, device, deployment or principal identifiers,
logs, packages, executables, or local state are included in this addendum.
The unchanged [read-only experiment](../../smart-http-readonly/) is the
source lineage; this separate directory doesn't change its pinned manifest.
