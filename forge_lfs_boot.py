"""Bind explicitly requested private LFS storage to a stable, known Forge generation."""
import hashlib
import itertools
import os
import re
import secrets
from pathlib import Path
import private_boot
import forge_boot
import forge_migrate

MARKER=".rv-lfs-binding-v1"

def prepare(root,forge,policy):
    if policy not in ("fresh","existing"):raise ValueError("Invalid RV_LFS_INIT")
    root,forge=Path(root),Path(forge)
    private_boot.check_dir(root)
    private_boot.check_dir(forge)
    # A legitimate snapshot restored to a new filesystem can keep its identity:
    # markers bind the pilot+generation, not changeable inode, username or password.
    logical=private_boot.read(forge/forge_boot.MARKER,256)+b"\0"+private_boot.read(forge/forge_migrate.ORIGIN,128)
    auth_dir=forge/"auth"
    private_boot.check_dir(auth_dir)
    nonce_path=auth_dir/".rv-lfs-instance-v1"
    entries={p.name for p in itertools.islice(root.iterdir(),3)}
    from forge_lfs_store import LFSStore
    if not entries:
        if policy!="fresh":raise ValueError("Existing LFS volume missing")
        if os.path.lexists(nonce_path):raise ValueError("Previously bound LFS volume missing; restore the matched volume")
        nonce=secrets.token_hex(32).encode("ascii")+b"\n"
        # Pilot holds the Forge generation lock. Persist the per-instance ID
        # before final readiness; ambiguous partial setups are never adopted.
        private_boot.write(nonce_path,nonce)
        private_boot.sync_dir(auth_dir)
    else:
        if entries!={MARKER,"store"} or not os.path.lexists(nonce_path):raise ValueError("Unknown, incomplete, or mismatched LFS volume")
        nonce=private_boot.read(nonce_path,65)
        if not re.fullmatch(rb"[0-9a-f]{64}\n",nonce):raise ValueError("Invalid LFS instance binding")
    expected=b"RattleVCS Forge LFS binding v1\n"+hashlib.sha256(logical+b"\0"+nonce).hexdigest().encode("ascii")+b"\n"
    if not entries:
        (root/"store").mkdir(mode=0o700)
        LFSStore.initialize(root/"store")
        private_boot.write(root/MARKER,expected)
        private_boot.sync_dir(root)
    else:
        if entries!={MARKER,"store"} or private_boot.read(root/MARKER,128)!=expected:
            raise ValueError("Unknown, incomplete, or mismatched LFS volume")
        private_boot.check_dir(root/"store")
        # Child opens, validates, and holds the store; no unbound initialization.
    return root/"store"
