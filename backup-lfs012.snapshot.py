"""One-shot, offline copy of a quiesced Forge 0.12 + bound LFS installation.

The same job can restore a verified stopped snapshot into three fresh volumes.
Never initialize or recover any source. Partial output is not usable.
"""
from contextlib import ExitStack, closing
import fcntl
import hashlib
import itertools
import os
import re
from pathlib import Path
import sqlite3
import stat
import sys

import domain_boot
import forge_auth
import forge_boot
import forge_lfs_boot
import forge_lfs_store as lfs
import forge_migrate
import pilot
import private_boot

OWNER = 65532
GUARD = ".paired-snapshot-in-progress"
DB = "auth.sqlite3"
NONCE = ".rv-lfs-instance-v1"
INPUTS = tuple(map(Path, ("/source-data", "/source-forge", "/source-lfs")))
OUTPUTS = tuple(map(Path, ("/data", "/forge", "/lfs")))
CHUNK = 256 * 1024
MAX_COMMON_FILES = 200000
MAX_COMMON_BYTES = 32 * 1024 ** 3
MAX_DIRECTORY_DEPTH = 32
FREE_HEADROOM = 64 * 1024 ** 2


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


def bounded_transfer(source, expected, target=None):
    """Digest/copy exactly the stat'd size, at most one fixed-size block in RAM."""
    digest = hashlib.sha256()
    left = expected
    while left:
        data = source.read(min(CHUNK, left))
        need(0 < len(data) <= left)
        left -= len(data)
        digest.update(data)
        if target is not None:
            target.write(data)
    need(not source.read(1))
    return digest.digest()


def tree(root, *, max_entries=MAX_COMMON_FILES, max_bytes=MAX_COMMON_BYTES,
         max_file=MAX_COMMON_BYTES):
    """Independent content and portable POSIX metadata snapshot. Paths never logged."""
    inventory = {}
    device = root.lstat().st_dev
    consumed = 0

    def walk(path, depth):
        nonlocal consumed
        need(depth <= MAX_DIRECTORY_DEPTH and len(inventory) < max_entries)
        status = path.lstat()
        need(status.st_dev == device and status.st_uid == os.geteuid()
             and status.st_gid == os.getegid() and not (status.st_mode & 0o7000))
        meta = (stat.S_IMODE(status.st_mode), status.st_uid, status.st_gid, status.st_mtime_ns)
        relative = path.relative_to(root)
        if stat.S_ISDIR(status.st_mode):
            inventory[relative] = ("d", meta, None, None)
            # Do not materialize an arbitrarily large directory before its cap.
            remaining = max_entries - len(inventory)
            with os.scandir(path) as entries:
                children = sorted(entry.name for entry in itertools.islice(entries, remaining + 1))
            need(len(children) <= remaining)
            for name in children:
                walk(path / name, depth + 1)
            need(same_entry(status, path.lstat()))
        else:
            need(stat.S_ISREG(status.st_mode) and status.st_nlink == 1
                 and 0 <= status.st_size <= max_file)
            consumed += status.st_size
            need(consumed <= max_bytes)
            with pread(path) as file:
                need(same_entry(status, os.fstat(file.fileno())))
                digest = bounded_transfer(file, status.st_size)
                need(same_entry(status, os.fstat(file.fileno())))
            inventory[relative] = ("f", meta, status.st_size, digest)

    walk(root, 0)
    return inventory


def lfs_tree(root, *, guard=False):
    return tree(root, max_entries=lfs.MAX_REPOS + lfs.MAX_GLOBAL_OBJECTS + 7 + guard,
                max_bytes=lfs.GLOBAL_QUOTA_BYTES + 1024, max_file=lfs.MAX_OBJECT_BYTES)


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
    # No journal sidecars or WAL; immutable read-only SQLite must never
    # ignore uncheckpointed changes. The LFS nonce is the only separate file.
    need({entry.name for entry in path.parent.iterdir()} == {DB, NONCE})
    need(stat.S_IMODE(path.lstat().st_mode) == 0o600
         and stat.S_IMODE((path.parent / NONCE).lstat().st_mode) == 0o600)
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
    return slugs


def validate_lfs(root, forge, slugs, inventory):
    """Recognize only a quiescent, matching, content-verified v1 LFS store."""
    base = Path("store")
    binding = Path(forge_lfs_boot.MARKER)
    marker, writer = base / lfs.MARKER, base / lfs.LOCK
    repos, stage = base / lfs.REPOS, base / lfs.STAGE
    directories = {Path("."), base, repos, stage}
    files = {binding: (0o600,), marker: (0o400,), writer: (0o600,)}
    for directory in directories:
        need(directory in inventory and inventory[directory][0] == "d"
             and inventory[directory][1][0] == 0o700)
    for path, modes in files.items():
        need(path in inventory and inventory[path][0] == "f"
             and inventory[path][1][0] in modes)
    logical = private_boot.read(forge / forge_boot.MARKER, 256) + b"\0" + private_boot.read(forge / forge_migrate.ORIGIN, 128)
    nonce = private_boot.read(forge / "auth" / NONCE, 65)
    need(re.fullmatch(rb"[0-9a-f]{64}\n", nonce) is not None)
    expected = b"RattleVCS Forge LFS binding v1\n" + hashlib.sha256(logical + b"\0" + nonce).hexdigest().encode("ascii") + b"\n"
    need(private_boot.read(root / binding, 128) == expected)
    with pread(root / marker) as f:
        need(f.read(len(lfs.MARK) + 1) == lfs.MARK)
    need(inventory[writer][2] == 0)

    counts = {}
    total_bytes = total_objects = 0
    for path, (kind, meta, size, digest) in inventory.items():
        if path in directories or path in files:
            continue
        need(path.is_relative_to(repos) and path != repos)
        parts = path.relative_to(repos).parts
        name = parts[0]
        need(lfs.good_slug(name) and name in slugs)
        if len(parts) == 1:
            need(kind == "d" and meta[0] == 0o700 and name not in counts)
            counts[name] = (0, 0)
        else:
            need(len(parts) == 2 and kind == "f" and meta[0] == 0o400
                 and name in counts and lfs.good_oid(parts[1]) and lfs.good_size(size)
                 and digest.hex() == parts[1])
            n, amount = counts[name]
            need(n < lfs.MAX_REPO_OBJECTS and amount + size <= lfs.REPO_QUOTA_BYTES)
            counts[name] = (n + 1, amount + size)
            total_objects += 1
            total_bytes += size
    need(len(counts) <= lfs.MAX_REPOS and total_objects <= lfs.MAX_GLOBAL_OBJECTS
         and total_bytes <= lfs.GLOBAL_QUOTA_BYTES)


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
                need(bounded_transfer(r, _size, w) == _digest)
                w.flush()
                set_meta(target, meta)
                os.fsync(w.fileno())
    for rel, (kind, meta, _size, _digest) in reversed(tuple(inventory.items())):
        if kind == "d":
            set_meta(dest / rel, meta)
            flush(dest / rel)


def _space(dests, inventories):
    by_device = {}
    for dest, inventory in zip(dests, inventories, strict=True):
        usage = os.statvfs(dest)
        dev = dest.lstat().st_dev
        free, used = by_device.get(dev, (usage.f_bavail * usage.f_frsize, 0))
        needed = sum((size or 0) + max(usage.f_frsize, 4096) for _, _, size, _ in inventory.values())
        by_device[dev] = (min(free, usage.f_bavail * usage.f_frsize), used + needed)
    need(all(free >= used + FREE_HEADROOM for free, used in by_device.values()))


def snapshot(sources=INPUTS, dests=OUTPUTS, uid=OWNER):
    os.umask(0o077)
    need(os.geteuid() == os.getegid() == uid and uid != 0)
    need(len(sources) == 3 and len(dests) == 3)
    roots = (*sources, *dests)
    for index, path in enumerate(roots):
        verify_mount(path, readonly=index < 3)
        private_boot.check_dir(path)
    need(all(not os.path.samefile(a, b) for a, b in itertools.combinations(roots, 2)))
    need(all(not any(dest.iterdir()) for dest in dests))
    with ExitStack() as held:
        # Keep all leases until every volume is copied, re-read and synced.
        lock(sources[0], pilot.LOCK, held)
        lock(sources[1], forge_boot.LOCK, held)
        private_boot.check_dir(sources[2] / "store")
        lock(sources[2] / "store", lfs.LOCK, held)
        stage = sources[2] / "store" / lfs.STAGE
        private_boot.check_dir(stage)
        need(not any(stage.iterdir()))
        walkers = (tree, tree, lfs_tree)
        before = tuple(walk(source) for walk, source in zip(walkers, sources, strict=True))
        slugs = validate_forge(sources[1], validate_legacy(sources[0]))
        validate_lfs(sources[2], sources[1], slugs, before[2])
        _space(dests, before)

        for dest in dests:
            reserve(dest)
        for source, dest, inventory in zip(sources, dests, before, strict=True):
            copy(source, dest, inventory)
        for i, (source, dest, inventory, walk) in enumerate(zip(sources, dests, before, walkers, strict=True)):
            actual = lfs_tree(dest, guard=True) if i == 2 else walk(dest)
            need(actual.pop(Path(GUARD))[0] == "d")
            need(actual == inventory == walk(source))
        # Never use any destination if the one shared PASS was not emitted.
        for dest, inventory in zip(dests, before, strict=True):
            (dest / GUARD).rmdir()
            set_meta(dest, inventory[Path(".")][1])
            flush(dest)
        for dest, inventory, walk in zip(dests, before, walkers, strict=True):
            need(walk(dest) == inventory)
        output_slugs = validate_forge(dests[1], validate_legacy(dests[0]))
        need(output_slugs == slugs)
        validate_lfs(dests[2], dests[1], output_slugs, before[2])


if __name__ == "__main__":
    try:
        snapshot()
    except Exception:
        print("RATTLE_LOCAL_BACKUP_LFS_TRIPLE_REFUSED", file=sys.stderr)
        sys.exit(1)
    print("RATTLE_LOCAL_BACKUP_LFS_TRIPLE_PASS")
