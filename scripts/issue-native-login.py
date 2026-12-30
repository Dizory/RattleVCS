#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Trusted Linux operator command for an already running native Forge.

Use the service UID, the instance's active/ and journal/ mounts, and a
private output pipe. No network endpoint can request a password reset.
"""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import time
from contextlib import closing

# Same schema 6 fingerprint and KDF as rust/browser/src/{issue_write,human_auth}.rs.
CATALOG = """SELECT group_concat(hex(CAST(type AS BLOB)) || ':' ||
    hex(CAST(name AS BLOB)) || ':' || hex(CAST(tbl_name AS BLOB)) || ':' ||
    coalesce(hex(CAST(sql AS BLOB)),'') ,'|')
    FROM (SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name)"""
PIN = "8e0b1237b369b7b9008d6bd360a804f3499b5709574977062e2c69610effb87d"
PURPOSE = b"\0RattleVCS Forge one-time password v1\0"


def require(condition):
    if not condition:
        raise ValueError("refused")


def check(path, directory=False):
    st = path.lstat()
    require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == (0o700 if directory else 0o600))
    if directory:
        require(stat.S_ISDIR(st.st_mode))
    else:
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
    return st.st_dev, st.st_ino


def check_running(lock):
    # The primary holds the lifetime lease. Never change a stopped volume
    # or patch the shutdown receipt. Refuse when no primary is running.
    try:
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return
    fcntl.flock(lock, fcntl.LOCK_UN)
    raise ValueError("no live owner")


def issue(root, username, revision):
    require(os.geteuid() != 0 and root.is_absolute() and root.resolve(strict=True) == root)
    require(re.fullmatch(r"[a-z][a-z0-9._-]{0,31}", username) and 0 <= revision <= 2**63 - 4)
    require(stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode))
    active, journal = root / "active", root / "journal"
    auth = active / "auth"
    dbfile = auth / "auth.sqlite3"
    gatefile, lockfile = journal / ".rv-native-publish.lock", active / ".rv-forge.lock"

    def identity():
        return (check(active, True), check(journal, True), check(auth, True),
                check(dbfile), check(gatefile), check(lockfile))

    ids = identity()
    require(len(set(ids)) == len(ids))
    deadline = int(time.time()) + 86400
    code = f"rv1_{deadline}_{secrets.token_urlsafe(18)}".encode("ascii")
    salt = secrets.token_bytes(16)
    material = PURPOSE + username.encode("ascii") + b"\0" + str(revision + 1).encode("ascii") + b"\0" + code
    digest = hashlib.pbkdf2_hmac("sha256", material, salt, 600_000, dklen=32)

    with lockfile.open("rb") as owner, gatefile.open("rb") as gate:
        for fd, expected in ((owner, ids[-1]), (gate, ids[-2])):
            meta = os.fstat(fd.fileno())
            require((meta.st_dev, meta.st_ino) == expected and meta.st_size == 0)
        check_running(owner)
        fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(ids == identity())
        for suffix in ("-wal", "-shm", "-journal"):
            require(not os.path.lexists(str(dbfile) + suffix))
        # Never replace the database file. Its inode is part of the mount contract.
        with closing(sqlite3.connect(dbfile.as_uri() + "?mode=rw", uri=True, timeout=1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            require(db.execute("PRAGMA main.application_id").fetchone() == (0x52564647,))
            require(db.execute("PRAGMA main.user_version").fetchone() == (6,))
            require(db.execute("PRAGMA main.journal_mode").fetchone() == ("delete",))
            schema = db.execute(CATALOG).fetchone()[0].encode("ascii")
            require(hashlib.sha256(schema).hexdigest() == PIN)
            changed = db.execute("""UPDATE main.users SET salt=?, password_digest=?, session_revision=session_revision+1
                WHERE username=? AND typeof(session_revision)='integer' AND session_revision=?""",
                (salt, digest, username, revision))
            require(changed.rowcount == 1)
            db.execute("DELETE FROM main.sessions WHERE username=?", (username,))
            db.execute("DELETE FROM main.personal_tokens WHERE username=?", (username,))
            require(ids == identity())
            check_running(owner)
            db.commit()
    sys.stdout.buffer.write(code + b"\n")
    sys.stdout.buffer.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory with the active and journal mounts")
    parser.add_argument("username")
    parser.add_argument("--expect-revision", type=int, required=True, help="current session_revision")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        issue(args.root, args.username, args.expect_revision)
    except (OSError, sqlite3.Error, ValueError, OverflowError):
        sys.exit("One-time sign-in not delivered. Check instance, lock, output pipe and account revision.")


if __name__ == "__main__":
    main()
