"""One-shot Dokploy Compose migration; the serving Application is stopped."""
from contextlib import closing
import fcntl
import itertools
import os
from pathlib import Path
import sqlite3
import stat
import sys

import domain_boot
import forge_auth
import forge_boot
import forge_migrate
import pilot
import private_boot

OLD_DATA = Path("/source-data")
OLD_FORGE = Path("/forge010")
NEW_FORGE = Path("/forge")
OWNER = 65532


def need(condition):
    if not condition:
        raise ValueError("Offline Forge copy refused")


def mount(path, *, readonly, table=Path("/proc/self/mountinfo")):
    # Fixed paths contain no mountinfo escaping. Reject stacked as well as
    # nested mounts rather than accepting evidence from a hidden mount.
    target = str(path)
    rows = [line.split() for line in table.read_text().splitlines()]
    matching = [row for row in rows if len(row) > 5 and row[4] == target]
    need(len(matching) == 1 and not any(len(row) > 5 and row[4].startswith(target + "/")
                                       for row in rows))
    options = set(matching[0][5].split(","))
    need(options & {"ro", "rw"} == ({"ro"} if readonly else {"rw"}))
    private_boot.check_dir(path)


def legacy_identity(root):
    need({p.name for p in root.iterdir()} ==
         {pilot.LOCK, "repo.git", private_boot.DIR, domain_boot.DIR})
    repo = root / "repo.git"
    private_boot.check_dir(repo)
    need(private_boot.read(repo / pilot.MARKER, 128) == pilot.MARK)
    need(pilot.privatefile(repo / "HEAD", 256) == b"ref: refs/heads/main\n")
    pilot.privatefile(repo / "config", 65536)
    for name in ("objects", "refs"):
        need(stat.S_ISDIR((repo / name).lstat().st_mode))
    old = private_boot.validate(root / private_boot.DIR)
    domain_boot.validate(root / domain_boot.DIR, old)
    return old["pilot-ca.pem"]


def run(old_data=OLD_DATA, old_forge=OLD_FORGE, new_forge=NEW_FORGE, *, uid=OWNER):
    os.umask(0o077)
    need(uid != 0 and os.geteuid() == os.getegid() == uid)
    need(forge_auth._SCHEMA_VERSION == 4)
    for path, readonly in ((old_data, True), (old_forge, True), (new_forge, False)):
        mount(path, readonly=readonly)
    need(all(not os.path.samefile(a, b)
             for a, b in itertools.combinations((old_data, old_forge, new_forge), 2)))
    need(not any(new_forge.iterdir()))
    fd = os.open(old_data / pilot.LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        detail = os.fstat(fd)
        need(stat.S_ISREG(detail.st_mode) and stat.S_IMODE(detail.st_mode) == 0o600
             and detail.st_nlink == 1 and detail.st_size == 0
             and detail.st_uid == os.geteuid() and detail.st_gid == os.getegid())
        # Pilot always takes the /data lock before its Forge lock. Keep it
        # through all checks; the copy helper takes the original Forge lock.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        identity = legacy_identity(old_data)
        forge_migrate.copy_upgrade(old_forge, new_forge, identity)
        forge_migrate.same_source(old_forge, new_forge)
        verify = forge_boot.prepare(new_forge, identity)
        try:
            store = forge_auth.Store(new_forge / "auth")
            with store._connection(snapshot=True) as db, closing(sqlite3.connect(":memory:")) as baseline:
                # Prepare checks the volume marker and exact repository inventory.
                baseline.executescript(forge_auth._schema_sql())
                db.execute("PRAGMA temp_store=MEMORY")
                need(forge_auth._schema_fingerprint(db) == forge_auth._schema_fingerprint(baseline))
                need(db.execute("PRAGMA quick_check").fetchall() == [("ok",)])
                need(db.execute("PRAGMA foreign_key_check").fetchone() is None)
        finally:
            os.close(verify)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        run()
    except Exception:
        print("RATTLE_OFFLINE_FORGE_COPY_REFUSED", file=sys.stderr)
        sys.exit(1)
    print("RATTLE_OFFLINE_FORGE_COPY_PASS")
