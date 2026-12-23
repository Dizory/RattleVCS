"""One private SHA-1 main branch for the opt-in v0.14 full-object Git mode.

The caller supplies the repo transaction guard and a live authorization
callback. Only previously reachable objects and this request's quarantine
may contribute to a new graph. Existing unreachable objects are never
adopted; an interrupted write can leave immutable, quota-accounted objects.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
import hashlib
import math
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import tempfile
import time

import forge_large_objects as objects
import forge_refs as refs
import receive_pack as legacy
from graph_links import commit_wire, tree_wire
from rv import safe_name

MIB = 1024 * 1024
MAX_GRAPH_BYTES = 56 * MIB
MAX_PACK_BYTES = 57 * MIB
MAX_RETAINED_BYTES = 96 * MIB
MAX_RETAINED_FILES = 384
MAX_GRAPH_OBJECTS = 128
MAX_GRAPH_LINKS = 4096
MAX_SECONDS = 150
FREE_FLOOR_BYTES = 64 * MIB
CHUNK = 256 * 1024
LARGE_CONFIG = (b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n"
                b"[extensions]\n\tobjectformat = sha1\n")
ZERO = "0" * 40
_MARK = ".rv-forge-registration"
_APP = Path(__file__).resolve().parent
_OID = re.compile(r"[0-9a-f]{40}", re.ASCII)
_PREFIX = re.compile(r"[0-9a-f]{2}", re.ASCII)
_SUFFIX = re.compile(r"[0-9a-f]{38}", re.ASCII)
_STAGE = re.compile(r"\.rvlarge-[0-9a-f]{32}\.part", re.ASCII)
_TYPES = (b"commit", b"tree", b"blob")
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


class GraphError(ValueError):
    """Bounded operation refused before changing the advertised reference."""


class PublicationUncertain(GraphError):
    """The ref renamed, but the operation could not confirm durable publication."""


def _until(deadline):
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise GraphError("Invalid graph deadline")
    bound = min(deadline, time.monotonic() + MAX_SECONDS)
    _check_time(bound)
    return bound


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise GraphError("Graph work deadline reached")


def _oid(value, *, unborn=False):
    if not isinstance(value, str) or not _OID.fullmatch(value) or (not unborn and value == ZERO):
        raise GraphError("Invalid Git object identifier")
    return value


def _names(fd, limit):
    result = set()
    with os.scandir(fd) as values:
        for entry in values:
            if len(result) >= limit:
                raise GraphError("Repository inventory exceeds limit")
            result.add(entry.name)
    return result


def _little(fd, name, mount, limit, *, private=False):
    with refs._leaf(fd, name, mount) as (opened, attrs):
        if private and stat.S_IMODE(attrs.st_mode) not in (0o400, 0o600):
            raise GraphError("Private repository metadata has unsafe mode")
        if attrs.st_size > limit:
            raise GraphError("Repository metadata exceeds limit")
        value = os.read(opened, limit + 1)
        if len(value) != attrs.st_size:
            raise GraphError("Repository metadata changed")
        return value


@dataclass(frozen=True)
class GraphLimits:
    extended: bool
    graph_bytes: int
    pack_bytes: int
    retained_bytes: int
    graph_objects: int
    retained_files: int
    graph_links: int
    tags_enabled: bool = False


_EXTENDED = GraphLimits(True, 192 * MIB, 196 * MIB, 240 * MIB, 512, 1024, 8192)


def _classic_limits():
    return GraphLimits(False, MAX_GRAPH_BYTES, MAX_PACK_BYTES, MAX_RETAINED_BYTES,
                       MAX_GRAPH_OBJECTS, MAX_RETAINED_FILES, MAX_GRAPH_LINKS)


def _read_limits(root, mount):
    config = _little(root, "config", mount, 256)
    if config == LARGE_CONFIG:
        return _classic_limits()
    from forge_history_profile import EXTENDED_CONFIG
    if config == EXTENDED_CONFIG:
        return _EXTENDED
    from forge_large_tag_profile import CLASSIC_TAG_CONFIG, EXTENDED_TAG_CONFIG
    if config == CLASSIC_TAG_CONFIG:
        return replace(_classic_limits(), tags_enabled=True)
    if config == EXTENDED_TAG_CONFIG:
        return replace(_EXTENDED, tags_enabled=True)
    raise GraphError("Large repository mode is not enabled")


@dataclass(frozen=True)
class _Repo:
    path: Path
    root: int
    objects: int
    heads: int
    tags: int
    mount: int
    limits: GraphLimits


@contextmanager
def _repo(path, *, multiref=False):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise GraphError("Repository path is not private")
    with refs._dir(path) as (root, mount):
        names = _names(root, 5)
        if names - {_MARK} != {"HEAD", "config", "objects", "refs"}:
            raise GraphError("Unsupported large repository layout")
        if _little(root, "HEAD", mount, 64) != b"ref: refs/heads/main\n":
            raise GraphError("Large repository HEAD must be main")
        limits = _read_limits(root, mount)
        if (limits.extended or limits.tags_enabled) and _MARK not in names:
            raise GraphError("This Large Git profile requires a registered Forge repository")
        if _MARK in names:
            slug = path.name.removesuffix(".git").encode("ascii", "strict")
            if not re.fullmatch(re.escape(slug) + rb":[0-9a-f]{64}", _little(root, _MARK, mount, 160, private=True)):
                raise GraphError("Invalid repository registration marker")
        with refs._dir("objects", at=root, mount=mount) as (obj, _):
            names = _names(obj, 258)
            if not {"pack", "info"} <= names or any(not _PREFIX.fullmatch(n) for n in names - {"pack", "info"}):
                raise GraphError("Unsupported object directory layout")
            with refs._dir("info", at=obj, mount=mount) as (info, _):
                if _names(info, 1):
                    raise GraphError("Object alternates or extra metadata not supported")
            with refs._dir("pack", at=obj, mount=mount) as (pack, _):
                if _names(pack, 1):
                    raise GraphError("Stored packs are not supported in large mode")
            with refs._dir("refs", at=root, mount=mount) as (refdir, _):
                if _names(refdir, 2) != {"heads", "tags"}:
                    raise GraphError("Unexpected ref namespace")
                with (refs._dir("tags", at=refdir, mount=mount) as (tags, _),
                      refs._dir("heads", at=refdir, mount=mount) as (heads, _)):
                    # Both verified descriptors must outlive the yielded
                    # state; early closing either can alias a reused fd.
                    if limits.tags_enabled:
                        from forge_large_tags import _snapshot_at
                        _snapshot_at(tags, mount, time.monotonic() + MAX_SECONDS)
                    elif _names(tags, 1):
                        raise GraphError("Tags are not supported by this Large Git profile")
                    if not multiref:
                        acceptable = _names(heads, 2)
                        if acceptable - {"main", "main.lock"}:
                            raise GraphError("Only main is supported")
                        if "main.lock" in acceptable:
                            # Keep a safe operator-visible lock untouched; reads
                            # still serve the old ref, writes fail at exclusive open.
                            _little(heads, "main.lock", mount, 41)
                    # Explicit multi-ref callers must inspect the full bounded
                    # heads namespace on this same opened directory before use.
                    yield _Repo(path, root, obj, heads, tags, mount, limits)


def profile_limits(repo, *, multiref=False):
    """Return the immutable quota profile of a verified repository layout."""
    try:
        with _repo(repo, multiref=multiref) as state:
            return state.limits
    except OSError:
        raise GraphError("Large repository profile is unavailable") from None


def _verify_limits(state, expected=None):
    if (expected is not None and state.limits != expected) or _read_limits(state.root, state.mount) != state.limits:
        raise GraphError("Large repository profile changed; retry")


def _tip(repo):
    try:
        raw = _little(repo.heads, "main", repo.mount, 41)
    except FileNotFoundError:
        return None
    if len(raw) != 41 or not raw.endswith(b"\n"):
        raise GraphError("Malformed main reference")
    try:
        return _oid(raw[:-1].decode("ascii"))
    except UnicodeError:
        raise GraphError("Malformed main reference") from None


def tip(repo):
    """Return the sole loose main OID (or None if unborn)."""
    try:
        with _repo(repo) as state:
            return _tip(state)
    except OSError:
        raise GraphError("Large repository is unavailable") from None


@dataclass(frozen=True)
class _Disk:
    path: Path
    size: int


def _inventory(repo, deadline):
    found = {}
    total = number = 0
    for prefix in sorted(_names(repo.objects, 258) - {"pack", "info"}):
        _check_time(deadline)
        with refs._dir(prefix, at=repo.objects, mount=repo.mount) as (fan, _):
            for name in sorted(_names(fan, repo.limits.retained_files)):
                _check_time(deadline)
                if not _SUFFIX.fullmatch(name) and not _STAGE.fullmatch(name):
                    raise GraphError("Unexpected loose object entry")
                # A crash can leave complete hardlinked staging aliases; keep
                # them fail-closed rather than mistaking them for adopted data.
                with refs._leaf(fan, name, repo.mount) as (_, info):
                    if info.st_size > objects.MAX_MEMBER:
                        raise GraphError("Stored object exceeds size limit")
                    total += info.st_size
                    number += 1
                    if total > repo.limits.retained_bytes or number > repo.limits.retained_files:
                        raise GraphError("Retained object storage exceeds limit")
                    if _SUFFIX.fullmatch(name):
                        found[prefix + name] = _Disk(repo.path / "objects" / prefix / name, info.st_size)
    return found, total, number


@contextmanager
def _input(path):
    fd = os.open(path, _READ)
    with os.fdopen(fd, "rb") as f:
        m = os.fstat(f.fileno())
        if (not stat.S_ISREG(m.st_mode) or m.st_uid != os.geteuid()
                or m.st_mode & 0o022 or m.st_nlink != 1
                or not 8 <= m.st_size <= objects.MAX_MEMBER):
            raise GraphError("Unsafe object input")
        yield f, m


@dataclass(frozen=True)
class _Node:
    path: Path
    typ: bytes
    size: int
    parents: tuple
    edges: tuple


def _native(op, cap, deadline):
    # Use the shipped legacy wire adapter, not its repo config/parser or a
    # shell. LC/LT validation therefore exercises the exact Rattle codecs.
    return legacy.ReceivePack._native(None, _APP / "rv-core", (), op, cap, deadline)


def _node(oid, kind, source, deadline, *, limits=None):
    try:
        return _parse_node(oid, kind, source, deadline, limits=limits)
    except GraphError:
        raise
    except ValueError as exc:
        raise GraphError("Invalid reachable object or native links") from exc


def _parse_node(oid, kind, source, deadline, *, limits=None):
    limits = _classic_limits() if limits is None else limits
    path = source.path
    with _input(path):
        actual, size, body = objects.inspect_loose(path, oid, metadata=kind != b"blob", deadline=deadline)
    if actual != kind:
        raise GraphError("Object has a wrong graph type")
    if hasattr(source, "typ") and (actual != source.typ or size != source.size):
        raise GraphError("Quarantine metadata changed")
    parents = ()
    edges = ()
    if actual == b"commit":
        if body is None:
            raise GraphError("Commit exceeds metadata budget")
        tree, raw_parents, _ = commit_wire(body, lambda op: _native(op, 345, deadline))
        parents = tuple(p.hex() for p in raw_parents)
        if len(set(parents)) != len(parents):
            raise GraphError("Duplicate commit parent")
        edges = ((tree.hex(), b"tree"),) + tuple((p, b"commit") for p in parents)
    elif actual == b"tree":
        if body is None:
            raise GraphError("Tree exceeds metadata budget")
        rows = tree_wire(body, lambda op: _native(op, objects.MAX_METADATA + 4, deadline),
                         limit=limits.graph_links)
        entries = []
        previous = None
        names = set()
        for mode, name, target in rows:
            safe_name(name)
            if name in names:
                raise GraphError("Duplicate tree member")
            names.add(name)
            # Strict Git tree ordering treats directory names as if they end
            # with '/'. Native verifies modes and entries, we assert the stock
            # strict fsck ordering here as an independent interoperability check.
            key = name + (b"/" if mode == b"40000" else b"")
            if previous is not None and key <= previous:
                raise GraphError("Invalid Git tree ordering")
            previous = key
            entries.append((target.hex(), b"tree" if mode == b"40000" else b"blob"))
        edges = tuple(entries)
    return _Node(path, actual, size, parents, edges)


def _walk(root, pick, deadline, *, cached=None, limits=None):
    limits = _classic_limits() if limits is None else limits
    seen = {}
    active = set()
    total = links = 0
    work = [(root, b"commit", False)]
    cached = cached or {}
    while work:
        _check_time(deadline)
        oid, kind, leaving = work.pop()
        if leaving:
            active.remove(oid)
            continue
        if oid in active:
            raise GraphError("Object graph contains a cycle")
        if oid in seen:
            if seen[oid].typ != kind:
                raise GraphError("Conflicting object graph types")
            continue
        _oid(oid)
        if len(seen) >= limits.graph_objects:
            raise GraphError("Reachable object count exceeds limit")
        node = cached.get(oid)
        if node is None:
            candidate = pick(oid)
            if candidate is None:
                raise GraphError("Required graph object is not in this push or trusted history")
            node = _node(oid, kind, candidate, deadline, limits=limits)
        elif node.typ != kind:
            raise GraphError("Conflicting object graph types")
        total += node.size
        links += len(node.edges)
        if total > limits.graph_bytes or links > limits.graph_links:
            raise GraphError("Reachable graph exceeds byte or link budget")
        seen[oid] = node
        active.add(oid)
        work.append((oid, kind, True))
        work.extend((child, expected, False) for child, expected in reversed(node.edges))
    return seen


def _contains_ancestor(graph, source, expected, deadline):
    visited = set()
    work = [source]
    while work:
        _check_time(deadline)
        candidate = work.pop()
        if candidate == expected:
            return True
        if candidate not in visited:
            visited.add(candidate)
            work.extend(graph[candidate].parents)
    return False


def _space(fd, reserve, *, inodes=0):
    space = os.fstatvfs(fd)
    block = space.f_frsize or space.f_bsize
    if inodes and space.f_favail < inodes:
        raise GraphError("Repository lacks the required free inodes")
    # Account conservatively for block rounding and small directory/lock
    # allocations. This is admission, not a reservation against other writers.
    if block <= 0 or space.f_bavail * block < FREE_FLOOR_BYTES + reserve + inodes * block:
        raise GraphError("Repository or temporary volume is below free-space floor")


def _incoming_limit(state, expected_limits, incoming_limit):
    # The closure cap is separate from the count of one ingested PACK. A
    # large-history repository still uses the classic import policy by default.
    if incoming_limit is None:
        return objects.MAX_OBJECTS
    if type(incoming_limit) is not int:
        raise GraphError("Invalid Large Git input object budget")
    if incoming_limit == objects.MAX_OBJECTS:
        return incoming_limit
    if (incoming_limit != objects.EXTENDED_MAX_OBJECTS or expected_limits is None
            or expected_limits != state.limits or not state.limits.extended):
        raise GraphError("Larger input budget requires a pinned extended profile")
    return incoming_limit


def _install_budget(state, additions, compressed_bytes, incoming_limit):
    if incoming_limit > objects.MAX_OBJECTS:
        # One inode per newly installed object, possible fanout directories,
        # and a bounded nested ref namespace + lock file. No inodes are
        # credited merely because another process might free them.
        inodes = len(additions) + len({oid[:2] for oid in additions}) + refs.MAX_BRANCH_COMPONENTS + 1
        _space(state.root, compressed_bytes, inodes=inodes)
    else:
        _space(state.root, compressed_bytes)


class _PackWriter:
    def __init__(self, file, limits):
        self.file = file
        self.limits = limits
        self.sha = hashlib.sha1(usedforsecurity=False)
        self.count = 0
        self.next_space_check = MIB

    def write(self, data):
        end = self.count + len(data) + 20
        if end > self.limits.pack_bytes:
            raise GraphError("Pack output exceeds limit")
        if self.limits.extended and end >= self.next_space_check:
            _space(self.file.fileno(), len(data) + 20)
            self.next_space_check = end + MIB
        if self.file.write(data) != len(data):
            raise GraphError("Short pack output")
        self.count += len(data)
        self.sha.update(data)
        return len(data)

    def finish(self):
        digest = self.sha.digest()
        if self.file.write(digest) != len(digest):
            raise GraphError("Short pack trailer")
        self.file.flush()
        self.file.seek(0)
        return self.count + len(digest)


def _open_extended_spool(root):
    # No mkstemp fallback: a crash can never leave a visible file in the
    # bare repo, and a large export cannot consume a memory-backed /tmp.
    if not hasattr(os, "O_TMPFILE"):
        raise GraphError("Anonymous large-history PACK spool unavailable")
    try:
        fd = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=root)
    except OSError:
        raise GraphError("Anonymous large-history PACK spool unavailable") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink or refs._mount(fd) != refs._mount(root)):
            raise GraphError("Private large-history PACK spool unavailable")
        return os.fdopen(fd, "w+b")
    except BaseException:
        os.close(fd)
        raise


def check_extended_spool(root):
    """Probe anonymous spooling on an already authenticated directory fd."""
    with _open_extended_spool(root):
        pass


def _pack(nodes, deadline, *, state=None):
    limits = _classic_limits() if state is None else state.limits
    file = _open_extended_spool(state.root) if limits.extended else tempfile.TemporaryFile(mode="w+b")
    try:
        overhead = 4 * MIB if limits.extended else MIB
        _space(file.fileno(), min(limits.pack_bytes, sum(item.size for item in nodes.values()) + overhead))
        writer = _PackWriter(file, limits)
        writer.write(struct.pack("!4sII", b"PACK", 2, len(nodes)))
        for oid, node in nodes.items():
            _check_time(deadline)
            objects.emit_member(node.path, oid, writer, deadline=deadline)
        _check_time(deadline)
        length = writer.finish()
    except BaseException:
        file.close()
        raise
    return file, length


def _staged_objects(staged, deadline, *, incoming_limit=None):
    cap = objects.MAX_OBJECTS if incoming_limit is None else incoming_limit
    if type(staged) is not dict or len(staged) > cap:
        raise GraphError("Invalid object quarantine or incoming object count")
    sizes = {}
    total = 0
    for oid, record in staged.items():
        _check_time(deadline)
        _oid(oid)
        if not isinstance(record, objects.Object) or record.oid != oid or record.typ not in _TYPES:
            raise GraphError("Invalid staged object record")
        bound = objects.MAX_BLOB if record.typ == b"blob" else objects.MAX_METADATA
        if type(record.size) is not int or not 0 <= record.size <= bound:
            raise GraphError("Invalid staged object size")
        total += record.size
        if total > objects.MAX_PAYLOAD:
            raise GraphError("Incoming object payload exceeds limit")
        with _input(record.path) as (_, info):
            sizes[oid] = info.st_size
    return sizes


def _same_object(left, right, deadline):
    # An unreachable repository object can only be reused if this pack
    # actually supplied it and the checked loose representations are equal.
    with _input(left) as (a, ia), _input(right) as (b, ib):
        if ia.st_size != ib.st_size:
            return False
        while True:
            _check_time(deadline)
            part = a.read(CHUNK)
            if part != b.read(CHUNK):
                return False
            if not part:
                return True


def _owned_unlink(fd, name, owner):
    if owner is None:
        return
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISREG(info.st_mode) and refs.identity(info) == owner:
            os.unlink(name, dir_fd=fd)
    except FileNotFoundError:
        pass


def _install(repo, oid, source, size, deadline):
    prefix, name = oid[:2], oid[2:]
    try:
        os.mkdir(prefix, mode=0o700, dir_fd=repo.objects)
    except FileExistsError:
        pass
    else:
        os.fsync(repo.objects)
    with refs._dir(prefix, at=repo.objects, mount=repo.mount) as (fan, _):
        stage = ".rvlarge-" + secrets.token_hex(16) + ".part"
        fd = os.open(stage, _CREATE, 0o600, dir_fd=fan)
        owned = None
        try:
            with os.fdopen(fd, "wb") as target, _input(source) as (body, info):
                owned = refs.identity(os.fstat(target.fileno()))
                if info.st_size != size:
                    raise GraphError("Quarantine object size changed")
                left = size
                while left:
                    _check_time(deadline)
                    part = body.read(min(CHUNK, left))
                    if not part or target.write(part) != len(part):
                        raise GraphError("Short object copy")
                    left -= len(part)
                if body.read(1):
                    raise GraphError("Quarantine object grew")
                target.flush()
                os.fchmod(target.fileno(), 0o400)
                os.fsync(target.fileno())
            objects.inspect_loose(repo.path / "objects" / prefix / stage, oid, deadline=deadline)
            actual = os.stat(stage, dir_fd=fan, follow_symlinks=False)
            if not stat.S_ISREG(actual.st_mode) or refs.identity(actual) != owned or actual.st_nlink != 1:
                raise GraphError("Object stage changed")
            os.link(stage, name, src_dir_fd=fan, dst_dir_fd=fan, follow_symlinks=False)
        finally:
            _owned_unlink(fan, stage, owned)
            os.fsync(fan)


def _allowed(authorize):
    value = authorize()
    if value is not True and value is not None:
        raise PermissionError("Publication no longer authorized")


def _publish(repo, old, new, deadline, authorize, *, publication_guard=None):
    lock = "main.lock"
    fd = os.open(lock, _CREATE, 0o600, dir_fd=repo.heads)
    owned = None
    try:
        with os.fdopen(fd, "wb") as stage:
            owned = refs.identity(os.fstat(stage.fileno()))
            stage.write(new.encode("ascii") + b"\n")
            stage.flush()
            os.fsync(stage.fileno())
        def check_ref():
            _verify_limits(repo)
            if (_tip(repo) or ZERO) != old:
                raise GraphError("Stale main reference")
            actual = os.stat(lock, dir_fd=repo.heads, follow_symlinks=False)
            if not stat.S_ISREG(actual.st_mode) or refs.identity(actual) != owned or actual.st_nlink != 1:
                raise GraphError("Main lock changed")
            refs.check_parent_identity(repo.path / "refs" / "heads", "main", repo.heads)
            _check_time(deadline)

        check_ref()
        _allowed(authorize)
        renamed = synced = False
        try:
            with publication_guard() if publication_guard is not None else nullcontext():
                check_ref()
                os.replace(lock, "main", src_dir_fd=repo.heads, dst_dir_fd=repo.heads)
                renamed = True
                owned = None
                os.fsync(repo.heads)
                synced = True
        except Exception:
            if renamed:
                raise PublicationUncertain("Main advanced; ref durability could not be confirmed") from None
            raise
        if not renamed:
            raise GraphError("Main ref was not published")
        if not synced:
            raise PublicationUncertain("Main advanced; ref durability could not be confirmed")
    finally:
        _owned_unlink(repo.heads, lock, owned)


def receive(repo, old, new, staged, *, deadline, authorize, expected_limits=None, incoming_limit=None,
            publication_guard=None):
    """Validate both closures and fully exercise clone export before fast-forward."""
    _oid(old, unborn=True)
    _oid(new)
    if old == new:
        raise GraphError("Main update must advance")
    deadline = _until(deadline)
    try:
        with _repo(repo) as state:
            _verify_limits(state, expected_limits)
            incoming_limit = _incoming_limit(state, expected_limits, incoming_limit)
            if (_tip(state) or ZERO) != old:
                raise GraphError("Stale main reference")
            disk, retained_bytes, retained_files = _inventory(state, deadline)
            sizes = _staged_objects(staged, deadline, incoming_limit=incoming_limit)
            prior = _walk(old, disk.get, deadline, limits=state.limits) if old != ZERO else {}
            graph = _walk(new, staged.get, deadline, cached=prior, limits=state.limits)
            if set(staged) - set(graph):
                raise GraphError("Incoming object is outside the new main closure")
            if old != ZERO and not _contains_ancestor(graph, new, old, deadline):
                raise GraphError("Main update is not a fast-forward")
            # Exercise the bounded real exporter before any persistent writes.
            file, _ = _pack(graph, deadline, state=state)
            file.close()
            additions = []
            for oid in staged:
                if oid in disk:
                    if not _same_object(staged[oid].path, disk[oid].path, deadline):
                        raise GraphError("Existing loose object differs from quarantined object")
                else:
                    additions.append(oid)
            incoming_bytes = sum(sizes[oid] for oid in additions)
            if (retained_bytes + incoming_bytes > state.limits.retained_bytes
                    or retained_files + len(additions) > state.limits.retained_files):
                raise GraphError("Retained object storage quota reached")
            _install_budget(state, additions, incoming_bytes, incoming_limit)
            _verify_limits(state)
            if (_tip(state) or ZERO) != old:
                raise GraphError("Stale main reference")
            _allowed(authorize)
            for oid in additions:
                _check_time(deadline)
                _install(state, oid, staged[oid].path, sizes[oid], deadline)
            _publish(state, old, new, deadline, authorize, publication_guard=publication_guard)
    except PermissionError:
        raise
    except (OSError, legacy.ReceiveError, legacy.Refused, objects.ObjectError) as exc:
        raise GraphError("Large object publication refused") from exc


def export(repo, expected_tip, *, deadline, expected_limits=None):
    """Return an owned file seeked at offset zero, containing a complete PACK."""
    _oid(expected_tip)
    deadline = _until(deadline)
    try:
        with _repo(repo) as state:
            _verify_limits(state, expected_limits)
            if _tip(state) != expected_tip:
                raise GraphError("Stale main reference")
            disk, _, _ = _inventory(state, deadline)
            graph = _walk(expected_tip, disk.get, deadline, limits=state.limits)
            file, size = _pack(graph, deadline, state=state)
            try:
                _verify_limits(state)
                if _tip(state) != expected_tip:
                    raise GraphError("Main changed while exporting")
            except BaseException:
                file.close()
                raise
            return file, size
    except (OSError, legacy.ReceiveError, legacy.Refused, objects.ObjectError) as exc:
        raise GraphError("Large object export refused") from exc
