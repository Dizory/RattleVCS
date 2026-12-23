"""Read-only v0.26 -> exact schema-5 v0.25 image rollback preflight.

This helper is not a rollback command. The operator stops and fences external
runners separately. Their local receipts and operator secrets are not mounted.
"""
import argparse
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

import forge_migrate
import pilot
import schema5_volume as volume

EXPECTED_025_SCHEMA = "5890a41a68e39dbf078f373aeb48bfb3344a0009c02555432a657718526d64a3"
ACK = "RV_ACK_RUNNER026_STOPPED_AND_RECONCILED"
STOPPED = "1"


class Unacknowledged(volume.Refused):
    """The operator has not asserted the offline runner cutover condition."""


class OutstandingLease(volume.Refused):
    """An earlier wake claim remains, including an expired unconfirmed lease."""


def check(legacy=volume.OLD_DATA, forge=volume.OLD_FORGE, *, source_lfs=None,
          runner_stopped_and_reconciled=False, uid=volume.OWNER, mount=None):
    if runner_stopped_and_reconciled is not True:
        raise Unacknowledged("Stop/fence external runner and reconcile local receipts before checking")
    helper = volume._backup()
    roots = [(legacy, True), (forge, True)] + ([(source_lfs, True)] if source_lfs is not None else [])
    volume._validate_roots(roots, uid, mount or helper.verify_mount)
    with ExitStack() as held:
        helper.lock(legacy, pilot.LOCK, held)
        helper.lock(forge, forge_migrate.LOCK, held)
        initial_legacy, initial_forge = helper.tree(legacy), helper.tree(forge)
        volume.need(not any(p.parts and p.parts[0] == "repo.git" and p.name.endswith(".lock")
                            for p in initial_legacy))
        identity = helper.validate_legacy(legacy)
        registry = volume._strict_forge(forge, identity, 5, initial_forge)
        exact = json.dumps(registry.schema, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        volume.need(hashlib.sha256(exact).hexdigest() == EXPECTED_025_SCHEMA)
        initial_lfs = volume._lfs_inventory(helper, source_lfs, forge, registry, held=held)
        stop = time.monotonic() + 20
        path = forge / "auth" / volume.DB
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.set_progress_handler(lambda: int(time.monotonic() > stop), 1000)
            if db.execute("SELECT 1 FROM forge_wake_jobs WHERE state='leased' LIMIT 1").fetchone():
                # Expiry alone does not prove the external worker made no
                # durable local receipt just before its acknowledgement.
                raise OutstandingLease("An outstanding wake lease must be reconciled or cancelled")
        volume.need(time.monotonic() < stop and helper.tree(legacy) == initial_legacy and
                    helper.tree(forge) == initial_forge)
        if source_lfs is not None:
            volume.need(helper.lfs_tree(source_lfs) == initial_lfs)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--with-lfs", action="store_true")
    args = p.parse_args()
    try:
        check(source_lfs=volume.OLD_LFS if args.with_lfs else None,
              runner_stopped_and_reconciled=os.environ.get(ACK) == STOPPED)
    except Unacknowledged:
        print("RATTLE_LOCAL_026_DOWNGRADE_RUNNER_NOT_FENCED", file=sys.stderr)
        return 3
    except OutstandingLease:
        print("RATTLE_LOCAL_026_DOWNGRADE_WAKE_LEASE_REFUSED", file=sys.stderr)
        return 2
    except Exception:
        print("RATTLE_LOCAL_026_DOWNGRADE_PREFLIGHT_REFUSED", file=sys.stderr)
        return 1
    print("RATTLE_LOCAL_026_DOWNGRADE_PREFLIGHT_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
