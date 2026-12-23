"""Stopped, read-only .29 -> exact .28 on the SAME schema6 data/Forge/LFS.

This tool never restores a backup, performs a migration, drops jobs, or starts
another instance. The operator must stop/fence writers and external recipients.
"""
import argparse
from contextlib import ExitStack
import os
import sys

import schema6_volume as volume

ACK="RV_ACK_RUNNER029_STOPPED_AND_RECONCILED"


def check(legacy=volume.OLD_DATA,forge=volume.OLD_FORGE,*,lfs_root=None,
          runner_stopped_and_reconciled=False,uid=volume.OWNER,mount=None):
    volume._quiesced(runner_stopped_and_reconciled)
    helper=volume.previous._backup()
    roots=(legacy,forge) if lfs_root is None else (legacy,forge,lfs_root)
    volume.previous._validate_roots([(p,True) for p in roots],uid,mount or helper.verify_mount)
    with ExitStack() as held:
        # Same repository/CA/nonces, exact expected schema/catalogue and no
        # unresolved merge lock/receipt or active/expired external claim.
        data,identity,store,registry,lfs=volume._source(helper,legacy,forge,lfs_root,held,
                                                        version=6,require_fenced=True)
        volume.need(helper.tree(legacy)==data and helper.tree(forge)==store)
        if lfs is not None:
            volume.need(helper.lfs_tree(lfs_root)==lfs)
        return registry


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--with-lfs",action="store_true")
    args=p.parse_args()
    try:
        check(lfs_root=volume.OLD_LFS if args.with_lfs else None,
              runner_stopped_and_reconciled=os.environ.get(ACK)=="1")
    except volume.Unacknowledged:
        print("RATTLE_LOCAL_029_DOWNGRADE_RUNNER_NOT_FENCED",file=sys.stderr)
        return 3
    except volume.OutstandingLease:
        print("RATTLE_LOCAL_029_DOWNGRADE_EXTERNAL_LEASE_REFUSED",file=sys.stderr)
        return 2
    except (OSError,ValueError,volume.auth.StoreError):
        print("RATTLE_LOCAL_029_DOWNGRADE_REFUSED",file=sys.stderr)
        return 1
    print("RATTLE_LOCAL_029_DOWNGRADE_PREFLIGHT_PASS")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
