"""One-shot read-only guard for reverting Forge 0.24 to Forge 0.23."""
from contextlib import closing
import fcntl
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time

import forge_auth as auth
import forge_boot
import forge_git
import forge_large_graph as graph
import forge_large_mode as large_mode
import forge_large_multi as multi
import forge_large_tags as tags
import forge_migrate
import pilot
import private_boot

SOURCE = Path("/source-forge")
OWNER = 65532
MAX_DB = 512 * 1024 * 1024
CHECK_SECONDS = 20
MAX_REPOSITORIES = 4096
NONCE = ".rv-lfs-instance-v1"


class DowngradeRefused(ValueError):
    """The journal or consistency of the stopped volume was not confirmed."""


class UnresolvedMerge(DowngradeRefused):
    """At least one merge publication remains in the journal."""


class UnresolvedRef(DowngradeRefused):
    """At least one Large Git ref or profile operation left a live lock."""


def need(ok):
    if not ok:
        raise DowngradeRefused("Preflight refused")


def _mount(root):
    need(pilot.exact_mount(root, readonly=True) and pilot.no_submounts(root))


def _open(path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _private_regular(s, uid, size=None):
    need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600
         and s.st_uid == s.st_gid == uid and s.st_nlink == 1
         and (size is None or s.st_size == size))


def _ref_locks(root, slugs, deadline):
    # Read only bounded canonical profile/ref metadata. Never enumerate packs
    # or follow object/target paths while deciding whether a writer was left.
    expected = {slug + ".git" for slug in slugs}
    private_boot.check_dir(root / "repos")
    with os.scandir(root / "repos") as values:
        for entry in values:
            need(time.monotonic() < deadline and entry.name in expected)
            expected.remove(entry.name)
    need(not expected)
    for slug in slugs:
        need(time.monotonic() < deadline)
        repo = forge_git.repo_path(root, slug)
        # A stopped crash can leave config.lock with either old config, or a
        # marked new profile. Treat it as ambiguous even before reading config.
        if os.path.lexists(repo / "config.lock"):
            raise UnresolvedRef("Unresolved profile lock")
        if not large_mode.mode(repo):
            continue
        with graph._repo(repo, multiref=True) as state:
            _heads, _dirs, branch_locks = multi._snapshot(state, deadline)
            tag_locks = tags._snapshot(state, deadline)[1] if state.limits.tags_enabled else ()
            if branch_locks or tag_locks:
                raise UnresolvedRef("Unresolved ref lock")


def check(root=SOURCE, *, uid=OWNER, verify_mount=_mount):
    """Keep the Forge runtime lease throughout inspection, with no writes."""
    root = Path(root).absolute()
    need(os.geteuid() == os.getegid() == uid and not uid == 0)
    verify_mount(root)
    private_boot.check_dir(root)
    with _open(root / forge_boot.LOCK) as lease:
        _private_regular(os.fstat(lease.fileno()), uid, 0)
        fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        need({p.name for p in root.iterdir()} == forge_boot.ENTRIES)
        need(re.fullmatch(rb"RattleVCS Forge v1\n[0-9a-f]{64}\n", private_boot.read(root / forge_boot.MARKER, 256)))
        need(private_boot.read(root / forge_migrate.V4, 128) == forge_migrate.V4MARK)
        need(re.fullmatch(rb"(fresh-v011|copied-v010 [0-9a-f]{64})\n",
                          private_boot.read(root / forge_migrate.ORIGIN, 128)))

        directory = root / "auth"
        private_boot.check_dir(directory)
        names = {p.name for p in directory.iterdir()}
        need(names in ({"auth.sqlite3"}, {"auth.sqlite3", NONCE}))
        if NONCE in names:
            need(re.fullmatch(rb"[0-9a-f]{64}\n", private_boot.read(directory / NONCE, 65)))
        db = directory / "auth.sqlite3"
        with _open(db) as db_file:
            info = os.fstat(db_file.fileno())
            _private_regular(info, uid)
            need(100 <= info.st_size <= MAX_DB)
            header = db_file.read(20)
            # Never ignore a journal or WAL by opening only a DB main file.
            need(header.startswith(b"SQLite format 3\x00") and header[18:20] == b"\x01\x01")
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(auth._schema_sql())
                expected = auth._schema_fingerprint(baseline)
            stop = time.monotonic() + CHECK_SECONDS
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
                conn.execute("PRAGMA query_only=ON")
                conn.execute("PRAGMA trusted_schema=OFF")
                conn.execute("PRAGMA temp_store=MEMORY")
                conn.set_progress_handler(lambda: int(time.monotonic() >= stop), 1000)
                need(conn.execute("PRAGMA application_id").fetchone() == (0x52564647,))
                need(conn.execute("PRAGMA user_version").fetchone() == (4,))
                need(auth._schema_fingerprint(conn) == expected)
                need(conn.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)])
                need(conn.execute("PRAGMA foreign_key_check").fetchone() is None)
                if conn.execute("SELECT 1 FROM pull_request_merges LIMIT 1").fetchone() is not None:
                    # An ordinary intent is also refused conservatively; the
                    # old worker must never reconcile a Large Git intent.
                    raise UnresolvedMerge("Unresolved merge journal")
                slugs = [row[0] for row in conn.execute(
                    "SELECT slug FROM repositories LIMIT ?", (MAX_REPOSITORIES + 1,))]
                need(len(slugs) <= MAX_REPOSITORIES and all(auth.good_slug(slug) for slug in slugs))
            _ref_locks(root, slugs, stop)
            need(_stamp(db.lstat()) == _stamp(info) and {p.name for p in directory.iterdir()} == names)
            need(time.monotonic() < stop)


def main():
    try:
        version = Path(pilot.__file__).with_name("pilot.py").read_text()
        need("RATTLE_FORGE_READY version=0.24 " in version and auth._SCHEMA_VERSION == 4)
        check()
    except UnresolvedMerge:
        print("RATTLE_LOCAL_024_DOWNGRADE_MERGE_REFUSED", file=sys.stderr)
        return 2
    except UnresolvedRef:
        print("RATTLE_LOCAL_024_DOWNGRADE_REF_REFUSED", file=sys.stderr)
        return 3
    except Exception:
        print("RATTLE_LOCAL_024_DOWNGRADE_PREFLIGHT_REFUSED", file=sys.stderr)
        return 1
    print("RATTLE_LOCAL_024_DOWNGRADE_PREFLIGHT_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
