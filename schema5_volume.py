"""Offline-only schema 4 -> 5 copy, and conservative rollback preflight.

The old Forge, shared legacy data and any bound LFS are read-only sources.
The only writer is the copy command, to a different, initially empty Forge.
The preflight never starts an old service, restores a snapshot, or writes.
"""

import argparse
from contextlib import ExitStack, closing
from dataclasses import dataclass
import hashlib
import importlib.util
import itertools
from pathlib import Path
import os
import re
import sqlite3
import stat
import struct
import sys
import time

import forge_auth as auth
import forge_lfs_store as lfs
import forge_migrate as migration
import pilot
import private_boot

OWNER = 65532
DB = "auth.sqlite3"
NONCE = ".rv-lfs-instance-v1"
SCHEMA5 = ".rv-forge-schema5"
SCHEMA5_MARK = b"RattleVCS Forge: isolated agent integrations, discussions and events v5\n"
RECEIPT = ".rv-v025-copy-receipt"
COPY_GUARD = ".rv-v025-copy-in-progress"
FRESH_ORIGIN = b"fresh-v025\n"
FRESH_RECEIPT = b"RattleVCS Forge 0.25 fresh; no rollback source\n"
COPY_PREFIX = b"RattleVCS Forge 0.25 copied schema4\n"
COPY_KEYS = ("legacy", "original", "converted", "lfs")
HEX = re.compile(rb"[0-9a-f]{64}")
OLD_ORIGIN = re.compile(rb"(fresh-v011|copied-v010 [0-9a-f]{64})\n")
AUTH_TABLE = re.compile(r"[a-z_][a-z0-9_]*\Z")
MAX_DB_BYTES = 512 * 1024 ** 2
MAX_REPOSITORIES = 4096
MAX_DB_SECONDS = 60
OLD_DATA = Path("/source-data")
OLD_FORGE = Path("/source-forge")
OLD_LFS = Path("/source-lfs")
NEW_FORGE = Path("/forge")
ROLLBACK_FORGE = Path("/candidate-forge")


class Refused(ValueError):
    """No mutation performed on any old source; never print private data."""


class Diverged(Refused):
    """The stopped copy differs from the original upgrade checkpoint."""


@dataclass(frozen=True)
class Database:
    schema: tuple
    slugs: frozenset
    nonce: bytes | None
    original_rows_digest: bytes


def need(ok):
    if not ok:
        raise Refused("Offline schema 5 precondition failed")


def _backup():
    """Use the exact packaged, bounded file copier; its schema-specific APIs are not used."""
    path = Path(migration.__file__).resolve().with_name("backup-lfs012.snapshot.py")
    spec = importlib.util.spec_from_file_location("_rv025_bounded_snapshot", path)
    need(spec is not None and spec.loader is not None)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _db_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _small_private_regular(info, *, mode=0o600):
    need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == mode and
         info.st_uid == os.geteuid() and info.st_gid == os.getegid() and info.st_nlink == 1)


def _expected_schema(version):
    with closing(sqlite3.connect(":memory:")) as baseline:
        baseline.executescript(auth._schema_sql(version))
        return tuple(auth._schema_fingerprint(baseline))


def _digest_field(h, value):
    if value is None:
        kind, data = b"n", b""
    elif isinstance(value, bytes):
        kind, data = b"b", value
    elif isinstance(value, str):
        kind, data = b"t", value.encode("utf-8")
    elif type(value) is int:
        kind, data = b"i", value.to_bytes(8, "big", signed=True)
    elif type(value) is float:
        kind, data = b"f", struct.pack(">d", value)
    else:
        raise Refused("Unrecognized offline record type")
    h.update(kind)
    h.update(len(data).to_bytes(8, "big"))
    h.update(data)


def _existing_rows(conn, tables):
    digest = hashlib.sha256(b"RattleVCS Forge schema4 logical rows v1\n")
    for table in sorted(tables):
        need(AUTH_TABLE.fullmatch(table) is not None)
        _digest_field(digest, table)
        # Exact sealed schema 4 uses ordinary rowid tables. Iterating in
        # rowid order streams without building an attacker-sized memory sort.
        for row in conn.execute(f'SELECT rowid,* FROM "{table}" ORDER BY rowid'):
            digest.update(b"r")
            _digest_field(digest, len(row))
            for value in row:
                _digest_field(digest, value)
        digest.update(b"e")
    return digest.digest()


def verify_database(directory, version, *, require_empty_extension=False):
    """Validate exact stopped rollback-journal SQLite; not a serving Store."""
    need(version in (4, 5))
    private_boot.check_dir(directory)
    path = directory / DB
    names = {p.name for p in directory.iterdir()}
    need(names in ({DB}, {DB, NONCE}))
    nonce = None
    if NONCE in names:
        nonce_path = directory / NONCE
        _small_private_regular(nonce_path.lstat())
        nonce = private_boot.read(nonce_path, 65)
        need(re.fullmatch(rb"[0-9a-f]{64}\n", nonce) is not None)

    start = path.lstat()
    _small_private_regular(start)
    need(100 <= start.st_size <= MAX_DB_BYTES)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as opened:
        need(_db_stamp(os.fstat(opened.fileno())) == _db_stamp(start))
        head = opened.read(20)
        need(head.startswith(b"SQLite format 3\0") and head[18:20] == b"\x01\x01")
        original = _expected_schema(4)
        expected = original if version == 4 else _expected_schema(5)
        old_tables = {name for kind, name, *_ in original if kind == "table"}
        deadline = time.monotonic() + MAX_DB_SECONDS
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            need(conn.execute("PRAGMA application_id").fetchone() == (auth._APP_ID,))
            need(conn.execute("PRAGMA user_version").fetchone() == (version,))
            need(tuple(auth._schema_fingerprint(conn)) == expected)
            need(conn.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",))
            need(conn.execute("PRAGMA foreign_key_check").fetchone() is None)
            # A copied inode cannot prove a pending or blocked merge receipt.
            need(conn.execute("SELECT 1 FROM pull_request_merges LIMIT 1").fetchone() is None)
            slugs = [r[0] for r in conn.execute("SELECT slug FROM repositories LIMIT ?", (MAX_REPOSITORIES + 1,))]
            need(len(slugs) <= MAX_REPOSITORIES and all(auth.good_slug(s) for s in slugs))
            if require_empty_extension:
                need(version == 5)
                for kind, name, *_ in expected:
                    if kind == "table" and name not in old_tables:
                        need(AUTH_TABLE.fullmatch(name) is not None)
                        if conn.execute(f'SELECT 1 FROM "{name}" LIMIT 1').fetchone() is not None:
                            raise Diverged("Schema 5 contains durable records; downgrade would discard state")
            original_digest = _existing_rows(conn, old_tables)
        need(time.monotonic() < deadline and _db_stamp(path.lstat()) == _db_stamp(start)
             and {p.name for p in directory.iterdir()} == names)
    return Database(expected, frozenset(slugs), nonce, original_digest)


def _read_receipt(root):
    name = root / RECEIPT
    _small_private_regular(name.lstat())
    raw = private_boot.read(name, 384)
    if raw == FRESH_RECEIPT:
        return None
    need(raw.startswith(COPY_PREFIX))
    lines = raw[len(COPY_PREFIX):].splitlines(keepends=True)
    need(len(lines) == len(COPY_KEYS))
    output = {}
    for key, line in zip(COPY_KEYS, lines, strict=True):
        prefix = key.encode("ascii") + b" "
        need(line.startswith(prefix) and line.endswith(b"\n"))
        value = line[len(prefix):-1]
        need(HEX.fullmatch(value) is not None or (key == "lfs" and value == b"absent"))
        output[key] = value
    return output


def validate_markers(root, identity, *, version):
    """Common boot/one-shot recognizer; no change, no cross-generation adoption."""
    marker = b"RattleVCS Forge v1\n" + hashlib.sha256(identity).hexdigest().encode("ascii") + b"\n"
    need(private_boot.read(root / migration.MARKER, 256) == marker)
    origin = private_boot.read(root / migration.ORIGIN, 128)
    if version == 4:
        need(OLD_ORIGIN.fullmatch(origin) is not None and
             private_boot.read(root / migration.V4, 128) == migration.V4MARK)
    else:
        need(version == 5 and private_boot.read(root / SCHEMA5, 128) == SCHEMA5_MARK)
        receipt = _read_receipt(root)
        need(origin == FRESH_ORIGIN if receipt is None else OLD_ORIGIN.fullmatch(origin) is not None)


def _strict_forge(root, identity, version, inventory, *, empty_extension=False):
    expected = {migration.LOCK, migration.MARKER, migration.ORIGIN, "auth", "repos"}
    if version == 4:
        expected.add(migration.V4)
    else:
        expected.update((SCHEMA5, RECEIPT))
    need({p.name for p in root.iterdir()} == expected)
    validate_markers(root, identity, version=version)
    registry = verify_database(root / "auth", version, require_empty_extension=empty_extension)
    repositories = root / "repos"
    private_boot.check_dir(repositories)
    need({p.name for p in repositories.iterdir()} == {slug + ".git" for slug in registry.slugs})
    need(not any(parts.parts and parts.parts[0] == "repos" and parts.name.endswith(".lock")
                 for parts in inventory))
    for slug in registry.slugs:
        repo = repositories / (slug + ".git")
        private_boot.check_dir(repo)
        for required in ("HEAD", "config"):
            need((repo / required).is_file())
        for required in ("objects", "refs"):
            private_boot.check_dir(repo / required)
    return registry


def _digest(items, *, converted=False):
    h = hashlib.sha256(b"RattleVCS Forge stopped portable inventory v1\n")
    for path, (kind, metadata, size, content) in sorted(items.items()):
        if converted and path in (Path(RECEIPT), Path(COPY_GUARD)):
            continue
        _digest_field(h, os.fsencode(path.as_posix()))
        _digest_field(h, kind)
        # Creating our receipt naturally updates the destination root mtime;
        # every other directory and file timestamp remains part of its check.
        for value in metadata[:3] if converted and path == Path(".") else metadata:
            _digest_field(h, value)
        _digest_field(h, size)
        _digest_field(h, content)
    return h.hexdigest().encode("ascii")


def _validate_roots(roots, uid, mount):
    need(uid != 0 and os.geteuid() == os.getegid() == uid)
    for path, readonly in roots:
        need(path.is_absolute() and ".." not in path.parts)
        mount(path, readonly=readonly)
        private_boot.check_dir(path)
    for (a, _), (b, _) in itertools.combinations(roots, 2):
        need(not os.path.samefile(a, b) and not a.is_relative_to(b) and not b.is_relative_to(a))


def _copy_receipt(legacy, original, converted, lfs_inventory):
    facts = (_digest(legacy), _digest(original), _digest(converted, converted=True),
             b"absent" if lfs_inventory is None else _digest(lfs_inventory))
    return COPY_PREFIX + b"".join(k.encode("ascii") + b" " + v + b"\n"
                                  for k, v in zip(COPY_KEYS, facts, strict=True))


def _lfs_inventory(helper, source, old_forge, registry, *, held):
    need((source is None) == (registry.nonce is None))
    if source is None:
        return None
    # The caller locks LFS after the global and Forge leases.
    private_boot.check_dir(source / "store")
    helper.lock(source / "store", lfs.LOCK, held)
    records = helper.lfs_tree(source)
    helper.validate_lfs(source, old_forge, registry.slugs, records)
    return records


def copy(legacy=OLD_DATA, source=OLD_FORGE, dest=NEW_FORGE, *, source_lfs=None, uid=OWNER, mount=None):
    """Copy the exact stopped schema 4; preserve the old LFS binding and every legacy row."""
    os.umask(0o077)
    helper = _backup()
    roots = [(legacy, True), (source, True), (dest, False)]
    if source_lfs is not None:
        roots.append((source_lfs, True))
    _validate_roots(roots, uid, mount or helper.verify_mount)
    need(not any(dest.iterdir()))
    with ExitStack() as held:
        helper.lock(legacy, pilot.LOCK, held)
        helper.lock(source, migration.LOCK, held)
        data = helper.tree(legacy)
        need(not any(p.parts and p.parts[0] == "repo.git" and p.name.endswith(".lock") for p in data))
        identity = helper.validate_legacy(legacy)
        original = helper.tree(source)
        registry = _strict_forge(source, identity, 4, original)
        lfs_records = _lfs_inventory(helper, source_lfs, source, registry, held=held)

        helper._space((dest,), (original,))
        guard = dest / COPY_GUARD
        guard.mkdir(mode=0o700)
        private_boot.sync_dir(dest)
        need({p.name for p in dest.iterdir()} == {COPY_GUARD})
        helper.copy(source, dest, original)
        identical = helper.tree(dest)
        need(identical.pop(Path(COPY_GUARD))[0] == "d")
        need(identical == original and helper.tree(source) == original)
        auth.Store._upgrade_v4_offline(dest / "auth")
        new = verify_database(dest / "auth", 5, require_empty_extension=True)
        need((new.slugs, new.nonce, new.original_rows_digest) ==
             (registry.slugs, registry.nonce, registry.original_rows_digest))
        (dest / migration.V4).unlink()
        private_boot.write(dest / SCHEMA5, SCHEMA5_MARK)
        converted = helper.tree(dest)
        for unchanged in (migration.MARKER, migration.ORIGIN, "repos"):
            p = Path(unchanged)
            want = {entry: row for entry, row in original.items() if entry.is_relative_to(p)}
            got = {entry: row for entry, row in converted.items() if entry.is_relative_to(p)}
            need(got == want)
        if registry.nonce is not None:
            need(converted[Path("auth") / NONCE] == original[Path("auth") / NONCE])
            helper.validate_lfs(source_lfs, dest, new.slugs, lfs_records)

        # The receipt is written only after a re-read of every immutable
        # source and after conversion has passed SQL and content checks.
        need(helper.tree(legacy) == data and helper.tree(source) == original)
        if source_lfs is not None:
            need(helper.lfs_tree(source_lfs) == lfs_records)
        expected_receipt = _copy_receipt(data, original, converted, lfs_records)
        private_boot.write(dest / RECEIPT, expected_receipt)
        validate_markers(dest, identity, version=5)
        private_boot.sync_dir(dest)
        # While the guard is present a serving container refuses this volume.
        need(_digest(helper.tree(dest), converted=True) == _digest(converted, converted=True))
        guard.rmdir()
        private_boot.sync_dir(dest)


def preflight(legacy=OLD_DATA, old=OLD_FORGE, current=ROLLBACK_FORGE, *,
              source_lfs=None, uid=OWNER, mount=None):
    """Authorize a *manual* image/Forge-volume rollback only while still identical."""
    helper = _backup()
    roots = [(legacy, True), (old, True), (current, True)]
    if source_lfs is not None:
        roots.append((source_lfs, True))
    _validate_roots(roots, uid, mount or helper.verify_mount)
    with ExitStack() as held:
        helper.lock(legacy, pilot.LOCK, held)
        helper.lock(old, migration.LOCK, held)
        helper.lock(current, migration.LOCK, held)
        saved = _read_receipt(current)
        need(saved is not None)
        old_data = helper.tree(legacy)
        old_inventory = helper.tree(old)
        new_inventory = helper.tree(current)
        if (saved["legacy"] != _digest(old_data) or saved["original"] != _digest(old_inventory) or
                saved["converted"] != _digest(new_inventory, converted=True)):
            raise Diverged("A stopped volume changed; never restore a stale ACL, ref or data snapshot")
        identity = helper.validate_legacy(legacy)
        old_registry = _strict_forge(old, identity, 4, old_inventory)
        new_registry = _strict_forge(current, identity, 5, new_inventory, empty_extension=True)
        need((old_registry.slugs, old_registry.nonce, old_registry.original_rows_digest) ==
             (new_registry.slugs, new_registry.nonce, new_registry.original_rows_digest))
        lfs_records = _lfs_inventory(helper, source_lfs, old, old_registry, held=held)
        lfs_digest = b"absent" if lfs_records is None else _digest(lfs_records)
        if saved["lfs"] != lfs_digest:
            raise Diverged("LFS volume changed; do not restore an unrelated historical checkpoint")
        if source_lfs is not None:
            helper.validate_lfs(source_lfs, current, new_registry.slugs, lfs_records)
        need(_read_receipt(current) == saved and helper.tree(legacy) == old_data and
             helper.tree(old) == old_inventory and helper.tree(current) == new_inventory)
        if source_lfs is not None:
            need(helper.lfs_tree(source_lfs) == lfs_records)


def backup(legacy=OLD_DATA, source=OLD_FORGE, dest_data=Path("/data"), dest_forge=NEW_FORGE, *,
           source_lfs=None, dest_lfs=Path("/lfs"), uid=OWNER, mount=None):
    """Snapshot all active schema 5 volumes coherently; may preserve new work."""
    os.umask(0o077)
    helper = _backup()
    sources = (legacy, source) if source_lfs is None else (legacy, source, source_lfs)
    dests = (dest_data, dest_forge) if source_lfs is None else (dest_data, dest_forge, dest_lfs)
    _validate_roots([(p, True) for p in sources] + [(p, False) for p in dests],
                    uid, mount or helper.verify_mount)
    need(all(not any(path.iterdir()) for path in dests))
    with ExitStack() as held:
        helper.lock(legacy, pilot.LOCK, held)
        helper.lock(source, migration.LOCK, held)
        data = helper.tree(legacy)
        need(not any(p.parts and p.parts[0] == "repo.git" and p.name.endswith(".lock") for p in data))
        identity = helper.validate_legacy(legacy)
        forge = helper.tree(source)
        registry = _strict_forge(source, identity, 5, forge)
        lfs_records = _lfs_inventory(helper, source_lfs, source, registry, held=held)
        walkers = (helper.tree, helper.tree) if lfs_records is None else (helper.tree, helper.tree, helper.lfs_tree)
        before = (data, forge) if lfs_records is None else (data, forge, lfs_records)
        helper._space(dests, before)
        for dest in dests:
            helper.reserve(dest)
        for src, dst, inventory in zip(sources, dests, before, strict=True):
            helper.copy(src, dst, inventory)
        for src, dst, inventory, walk in zip(sources, dests, before, walkers, strict=True):
            current = helper.lfs_tree(dst, guard=True) if walk is helper.lfs_tree else walk(dst)
            need(current.pop(Path(helper.GUARD))[0] == "d")
            need(current == inventory == walk(src))
        # Never adopt any target if this single coherent command did not emit PASS.
        for dst, inventory in zip(dests, before, strict=True):
            (dst / helper.GUARD).rmdir()
            helper.set_meta(dst, inventory[Path(".")][1])
            helper.flush(dst)
        for dst, inventory, walk in zip(dests, before, walkers, strict=True):
            need(walk(dst) == inventory)
        need(helper.validate_legacy(dests[0]) == identity)
        restored = _strict_forge(dests[1], identity, 5, forge)
        need(restored == registry)
        if lfs_records is not None:
            helper.validate_lfs(dests[2], dests[1], registry.slugs, lfs_records)
        # No operator seed from an environment/secret mount is included in
        # any source or is needed to validate a coherent data snapshot.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("copy", "preflight", "backup"))
    parser.add_argument("--with-lfs", action="store_true", help="Require the matching existing /source-lfs mount")
    args = parser.parse_args()
    action = args.command.upper()
    try:
        job = {"copy": copy, "preflight": preflight, "backup": backup}[args.command]
        job(source_lfs=OLD_LFS if args.with_lfs else None)
    except Diverged:
        print("RATTLE_LOCAL_025_" + action + "_DIVERGED", file=sys.stderr)
        return 2
    except Exception:
        print("RATTLE_LOCAL_025_" + action + "_REFUSED", file=sys.stderr)
        return 1
    print("RATTLE_LOCAL_025_" + action + "_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
