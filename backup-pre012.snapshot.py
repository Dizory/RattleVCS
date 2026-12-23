"""One-shot app-only, two-volume snapshot from a stopped RattleVCS Forge 0.11."""
from contextlib import ExitStack, closing
import fcntl
import hashlib
import itertools
import os
import re
from pathlib import Path
import shutil
import sqlite3
import stat
import sys

import domain_boot
import forge_auth
import forge_boot
import forge_migrate
import pilot
import private_boot

OWNER = 65532
GUARD = ".paired-snapshot-in-progress"
DB = "auth.sqlite3"
INPUTS = (Path("/source-data"), Path("/source-forge"))
OUTPUTS = (Path("/data"), Path("/forge"))


def need(condition):
    if not condition:
        raise ValueError("refused")


def verify_mount(path, readonly):
    need(pilot.exact_mount(path))
    need(pilot.exact_mount(path, readonly=True) == readonly)
    # Fixed Docker destinations contain no mountinfo escape sequences.
    prefix = str(path) + "/"
    rows = (line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines())
    need(not any(len(row) > 5 and row[4].startswith(prefix) for row in rows))


def flush(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pread(path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")


def same_entry(left, right):
    def fields(s):
        return s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns
    return fields(left) == fields(right)


def tree(root):
    """Independent content and portable POSIX metadata snapshot. Paths never logged."""
    inventory = {}
    device = root.lstat().st_dev

    def walk(path):
        status = path.lstat()
        need(status.st_dev == device and status.st_uid == os.geteuid()
             and status.st_gid == os.getegid() and not (status.st_mode & 0o7000))
        meta = (stat.S_IMODE(status.st_mode), status.st_uid, status.st_gid, status.st_mtime_ns)
        relative = path.relative_to(root)
        if stat.S_ISDIR(status.st_mode):
            inventory[relative] = ("d", meta, None, None)
            for child in sorted(path.iterdir()):
                walk(child)
            need(same_entry(status, path.lstat()))
        else:
            need(stat.S_ISREG(status.st_mode) and status.st_nlink == 1)
            with pread(path) as file:
                need(same_entry(status, os.fstat(file.fileno())))
                digest = hashlib.file_digest(file, "sha256").digest()
                need(same_entry(status, os.fstat(file.fileno())))
            inventory[relative] = ("f", meta, status.st_size, digest)

    walk(root)
    return inventory


def lock(root, name, stack):
    file = stack.enter_context(pread(root / name))
    status = os.fstat(file.fileno())
    need(stat.S_ISREG(status.st_mode) and stat.S_IMODE(status.st_mode) == 0o600
         and status.st_size == 0 and status.st_uid == os.geteuid()
         and status.st_gid == os.getegid() and status.st_nlink == 1)
    fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def fingerprint(conn):
    sql = "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"
    return conn.execute(sql).fetchall()


def sqlite_repositories(path):
    # A quiesced 0.11 registry uses rollback journaling. No sidecars or WAL:
    # immutable read-only SQLite must never ignore uncheckpointed changes.
    need({entry.name for entry in path.parent.iterdir()} == {DB})
    need(stat.S_IMODE(path.lstat().st_mode) == 0o600)
    with pread(path) as file:
        header = file.read(20)
    need(header.startswith(b"SQLite format 3\x00") and header[18:20] == b"\x01\x01")
    need(forge_auth._SCHEMA_VERSION == 4)
    with closing(sqlite3.connect(":memory:")) as baseline:
        baseline.executescript(forge_auth._schema_sql())
        expected = fingerprint(baseline)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA temp_store=MEMORY")
        need(conn.execute("PRAGMA application_id").fetchone() == (0x52564647,))
        need(conn.execute("PRAGMA user_version").fetchone() == (4,))
        need(fingerprint(conn) == expected)
        need(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)])
        need(conn.execute("PRAGMA foreign_key_check").fetchone() is None)
        slugs = {row[0] for row in conn.execute("SELECT slug FROM repositories")}
    need(all(forge_auth.good_slug(slug) for slug in slugs))
    return slugs


def validate_legacy(root):
    need({p.name for p in root.iterdir()} == {pilot.LOCK, "repo.git", private_boot.DIR, domain_boot.DIR})
    repo = root / "repo.git"
    need(private_boot.read(repo / pilot.MARKER, 128) == pilot.MARK)
    need(all((repo / name).is_file() for name in ("HEAD", "config")))
    need(all((repo / name).is_dir() for name in ("objects", "refs")))
    private = private_boot.validate(root / private_boot.DIR)
    domain_boot.validate(root / domain_boot.DIR, private)
    return private["pilot-ca.pem"]


def validate_forge(root, identity):
    # Refuse unknown/interrupted catalogue stages; never recover the sources.
    need({p.name for p in root.iterdir()} == {forge_boot.LOCK, forge_boot.MARKER, forge_migrate.V4,
                                              forge_migrate.ORIGIN, "auth", "repos"})
    need(private_boot.read(root / forge_migrate.V4, 128) == forge_migrate.V4MARK)
    origin = private_boot.read(root / forge_migrate.ORIGIN, 128)
    need(re.fullmatch(rb"(fresh-v011|copied-v010 [0-9a-f]{64})\n", origin))
    marker = b"RattleVCS Forge v1\n" + hashlib.sha256(identity).hexdigest().encode() + b"\n"
    need(private_boot.read(root / forge_boot.MARKER, 256) == marker)
    private_boot.check_dir(root / "auth")
    repos = root / "repos"
    private_boot.check_dir(repos)
    slugs = sqlite_repositories(root / "auth" / DB)
    need({p.name for p in repos.iterdir()} == {slug + ".git" for slug in slugs})
    for slug in slugs:
        repo = repos / (slug + ".git")
        private_boot.check_dir(repo)
        need(all((repo / name).is_file() for name in ("HEAD", "config")))
        need(all((repo / name).is_dir() for name in ("objects", "refs")))


def reserve(dst):
    guard = dst / GUARD
    guard.mkdir(mode=0o700)
    flush(dst)
    need({p.name for p in dst.iterdir()} == {GUARD})


def set_meta(path, meta):
    mode, _uid, _gid, mtime = meta
    os.chmod(path, mode)
    os.utime(path, ns=(mtime, mtime))


def copy(source, dest, inventory):
    for rel, (kind, meta, _size, _digest) in inventory.items():
        if rel == Path("."):
            continue
        target = dest / rel
        if kind == "d":
            target.mkdir(mode=0o700)
        else:
            with pread(source / rel) as r, target.open("xb") as w:
                shutil.copyfileobj(r, w, 256 * 1024)
                w.flush()
                set_meta(target, meta)
                os.fsync(w.fileno())
    for rel, (kind, meta, _size, _digest) in reversed(tuple(inventory.items())):
        if kind == "d":
            set_meta(dest / rel, meta)
            flush(dest / rel)


def snapshot(sources=INPUTS, dests=OUTPUTS, uid=OWNER):
    os.umask(0o077)
    need(os.geteuid() == os.getegid() == uid and uid != 0)
    need(len(sources) == 2 and len(dests) == 2)
    roots = (*sources, *dests)
    for index, path in enumerate(roots):
        verify_mount(path, readonly=index < 2)
        private_boot.check_dir(path)
    need(all(not os.path.samefile(a, b) for a, b in itertools.combinations(roots, 2)))
    need(all(not any(dest.iterdir()) for dest in dests))
    with ExitStack() as held:
        # Match the serving application's lock order, retained through verification and fsync.
        lock(sources[0], pilot.LOCK, held)
        lock(sources[1], forge_boot.LOCK, held)
        before = tuple(tree(source) for source in sources)
        validate_forge(sources[1], validate_legacy(sources[0]))
        for dest in dests:
            reserve(dest)
        for source, dest, inventory in zip(sources, dests, before, strict=True):
            copy(source, dest, inventory)
        for source, dest, inventory in zip(sources, dests, before, strict=True):
            actual = tree(dest)
            need(actual.pop(Path(GUARD))[0] == "d")
            need(actual == inventory == tree(source))
        # Neither volume is a usable snapshot unless the paired PASS was logged.
        for dest, inventory in zip(dests, before, strict=True):
            (dest / GUARD).rmdir()
            set_meta(dest, inventory[Path(".")][1])
            flush(dest)
        for dest, inventory in zip(dests, before, strict=True):
            need(tree(dest) == inventory)


if __name__ == "__main__":
    try:
        snapshot()
    except Exception:
        print("RATTLE_LOCAL_BACKUP_PAIR_REFUSED", file=sys.stderr)
        sys.exit(1)
    print("RATTLE_LOCAL_BACKUP_PAIR_PASS")
