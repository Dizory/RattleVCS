"""Serving-side schema 6 volume verification; never convert the serving root."""

import fcntl
import hashlib
import os
from pathlib import Path
import stat

import forge_auth
import forge_catalogue as catalogue
import forge_migrate as migration
import private_boot
import schema6_volume as schema6

MARKER = migration.MARKER
LOCK = migration.LOCK


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def prepare(root, identity):
    """Retain the returned exclusive fd until the serving process stops."""
    root = Path(root)
    private_boot.check_dir(root)
    wanted = b"RattleVCS Forge v1\n" + hashlib.sha256(identity).hexdigest().encode() + b"\n"
    fresh = not any(root.iterdir())
    if not fresh:
        schema6.validate_markers(root, identity, allow_catalogue=True)
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if fresh:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(root / LOCK, flags, 0o600)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
              info.st_uid == os.geteuid() and info.st_gid == os.getegid() and
              info.st_size == 0 and stat.S_IMODE(info.st_mode) == 0o600,
              "Unsafe Forge volume lease")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if fresh:
            check({p.name for p in root.iterdir()} == {LOCK}, "Forge volume changed")
            (root / "repos").mkdir(mode=0o700)
            forge_auth.Store(root / "auth")
            private_boot.write(root / migration.ORIGIN, schema6.FRESH_ORIGIN)
            private_boot.write(root / schema6.SCHEMA6, schema6.SCHEMA6_MARK)
            private_boot.write(root / schema6.RECEIPT, schema6.FRESH_RECEIPT)
            private_boot.write(root / MARKER, wanted)
            private_boot.sync_dir(root)
        schema6.validate_markers(root, identity, allow_catalogue=True)
        private_boot.check_dir(root / "repos")
        private_boot.check_dir(root / "auth")
        check((root / "auth" / "auth.sqlite3").is_file(), "Forge registry missing; refusing reinitialization")
        store = forge_auth.Store(root / "auth")
        with store._connection(snapshot=True) as conn:
            check(tuple(forge_auth._schema_fingerprint(conn)) == schema6.expected_schema(),
                  "Unexpected schema 6 catalog; refusing to serve")
        catalogue.recover(root, store)
        registered = store.repos()
        check(all(forge_auth.good_slug(slug) for slug in registered), "Invalid Forge registry")
        disk = list((root / "repos").iterdir())
        check(all(stat.S_ISDIR(p.lstat().st_mode) for p in disk) and
              {p.name for p in disk} == {slug + ".git" for slug in registered},
              "Repository inventory mismatch; inspect snapshot; will not adopt or erase")
        return fd
    except BaseException:
        os.close(fd)
        raise
