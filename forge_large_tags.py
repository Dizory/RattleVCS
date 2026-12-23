"""Opt-in immutable, flat lightweight tags for Large Git.

Every tag must name a real commit already reachable from this repository's
current branch union. No annotated tag objects, arbitrary OID fetch or tag
updates/deletions. Call below the usual scoped repository guard.
"""
from collections import deque
from contextlib import nullcontext
import hashlib
import os
import time

import forge_large_browse as browse
import forge_large_graph as graph
import forge_large_multi as multi
import forge_refs as refs
import forge_tags as legacy_names

MAX_TAGS = 16
MAX_WANTS = multi.MAX_BRANCHES + MAX_TAGS
PREFIX = b"refs/tags/"
_LOCK = ".lock"
_empty_header = b"PACK" + b"\0\0\0\2" + b"\0" * 4
EMPTY_PACK = _empty_header + hashlib.sha1(_empty_header, usedforsecurity=False).digest()
valid = legacy_names.valid
good_wire = legacy_names.good_wire


class TagError(graph.GraphError):
    """A requested tag cannot be safely created, advertised or read."""


def _snapshot_at(tags_fd, mount, deadline):
    """Inspect bounded exact loose tags and safe locks using an anchored FD."""
    current, locks = {}, set()
    graph._check_time(deadline)
    with os.scandir(tags_fd) as values:
        for entry in values:
            graph._check_time(deadline)
            name = entry.name
            if name.endswith(_LOCK):
                short = name[:-len(_LOCK)]
                if not valid(short) or len(locks) >= MAX_TAGS:
                    raise TagError("Invalid Large Git tag lock inventory")
                with refs._leaf(tags_fd, name, mount) as (fd, info):
                    if info.st_mode & 0o077 or info.st_size not in (0, 41):
                        raise TagError("Unsafe Large Git tag lock")
                    row = os.read(fd, 42)
                    if len(row) != info.st_size:
                        raise TagError("Large Git tag lock changed")
                    if row and (not refs._OID_ROW.fullmatch(row) or row == b"0" * 40 + b"\n"):
                        raise TagError("Malformed Large Git tag lock")
                locks.add(short)
                continue
            if not valid(name) or len(current) >= MAX_TAGS:
                raise TagError("Invalid Large Git tag inventory")
            raw, _info = refs._read_at(tags_fd, name, mount)
            current[name] = raw.decode("ascii")
    return dict(sorted(current.items())), locks


def _snapshot(state, deadline):
    if not state.limits.tags_enabled:
        raise TagError("Large Git tags are not enabled for this repository")
    return _snapshot_at(state.tags, state.mount, deadline)


def _same_tags(state, expected, deadline):
    graph._verify_limits(state)
    current, locks = _snapshot(state, deadline)
    if current != expected:
        raise TagError("Large Git tag snapshot is stale")
    return current, locks


def _assert_targets(tags, nodes):
    for oid in tags.values():
        node = nodes.get(oid)
        if node is None or node.typ != b"commit":
            raise TagError("Large Git tag target is not a reachable commit")


def _prove_commits(state, heads, tags, deadline):
    # Discovery need not read all 192 MiB of blobs: traverse only verified,
    # native-parsed immutable commit ancestry, never user-supplied OID roots.
    needed = set(tags.values())
    if not needed:
        return
    reached = set()
    pending = deque(dict.fromkeys(heads.values()))
    links = 0
    while pending and needed:
        graph._check_time(deadline)
        commit = pending.popleft()
        if commit in reached:
            continue
        if len(reached) >= state.limits.graph_objects:
            raise TagError("Large Git tag reachability budget")
        _, parents, _ = browse._commit(state, commit, deadline)
        reached.add(commit)
        needed.discard(commit)
        links += len(parents)
        if links > state.limits.graph_links:
            raise TagError("Large Git tag link budget")
        pending.extend(parent for parent in parents if parent not in reached)
    if needed:
        raise TagError("Large Git tag target is not a reachable commit")


def ref_inventory(repo, *, deadline=None, expected_limits=None):
    """Return checked current branch + tag maps for discovery/negotiation."""
    deadline = graph._until(time.monotonic() + graph.MAX_SECONDS if deadline is None else deadline)
    try:
        with graph._repo(repo, multiref=True) as state:
            graph._verify_limits(state, expected_limits)
            heads, _, _ = multi._snapshot(state, deadline)
            tags, _ = _snapshot(state, deadline)
            _prove_commits(state, heads, tags, deadline)
            multi._same_heads(state, heads, deadline)
            _same_tags(state, tags, deadline)
            return heads, tags
    except TagError:
        raise
    except (OSError, ValueError):
        raise TagError("Large Git tag inventory cannot be verified") from None


def snapshot(repo, *, deadline=None):
    """Return validated immutable lightweight tag names -> full commit OIDs."""
    return ref_inventory(repo, deadline=deadline)[1]


def _present(state):
    with refs._dir(state.path, mount=state.mount) as (root, _):
        if refs.identity(os.fstat(root)) != refs.identity(os.fstat(state.root)):
            raise TagError("Large Git repository identity changed")
        with refs._dir("refs", at=root, mount=state.mount) as (rd, _):
            with refs._dir("tags", at=rd, mount=state.mount) as (td, _):
                if refs.identity(os.fstat(td)) != refs.identity(os.fstat(state.tags)):
                    raise TagError("Large Git tag namespace changed")


def _publish(state, name, oid, heads, tags, deadline, authorize, publication_guard):
    lock, row = name + _LOCK, oid.encode("ascii") + b"\n"
    owned, linked = None, False
    fd = os.open(lock, graph._CREATE, 0o600, dir_fd=state.tags)
    try:
        with os.fdopen(fd, "wb") as file:
            owned = refs.identity(os.fstat(file.fileno()))
            if file.write(row) != len(row):
                raise TagError("Short Large Git tag write")
            file.flush()
            os.fsync(file.fileno())

        def verify():
            multi._same_heads(state, heads, deadline)
            _same_tags(state, tags, deadline)
            with refs._leaf(state.tags, lock, state.mount) as (lock_fd, info):
                if refs.identity(info) != owned or info.st_size != len(row) or os.read(lock_fd, 42) != row:
                    raise TagError("Large Git tag lock changed")
            _present(state)
            graph._check_time(deadline)

        verify()
        graph._allowed(authorize)
        durable = False
        with publication_guard() if publication_guard is not None else nullcontext():
            # Serialize effective Git ACL with actual tag visibility; the
            # expensive graph verification above never holds this DB guard.
            verify()
            # A hardlink gives atomic no-overwrite publication even if a
            # writer bypasses the repository lock. Remove only our inode.
            os.link(lock, name, src_dir_fd=state.tags, dst_dir_fd=state.tags, follow_symlinks=False)
            linked = True
            graph._owned_unlink(state.tags, lock, owned)
            actual, attributes = refs._read_at(state.tags, name, state.mount)
            if actual != oid.encode("ascii") or refs.identity(attributes) != owned:
                raise TagError("Published Large Git tag inode changed")
            owned = None
            _present(state)
            _same_tags(state, {**tags, name: oid}, deadline)
            os.fsync(state.tags)
            durable = True
        if not durable:
            raise TagError("Large Git tag was not durably published")
    except Exception:
        if linked:
            raise graph.PublicationUncertain("Large Git tag publication is not confirmed") from None
        raise
    finally:
        if owned is not None:
            try:
                graph._owned_unlink(state.tags, lock, owned)
            except OSError:
                pass


def create(repo, name, oid, *, deadline, authorize, expected_limits=None, publication_guard=None):
    """Create one lightweight tag on a validated, reachable commit only."""
    if not valid(name):
        raise TagError("Unsupported Large Git tag name")
    if not callable(authorize) or (publication_guard is not None and not callable(publication_guard)):
        raise ValueError("Invalid Large Git tag publication authorization")
    graph._oid(oid)
    deadline = graph._until(deadline)
    try:
        with graph._repo(repo, multiref=True) as state:
            graph._verify_limits(state, expected_limits)
            tags, locks = _snapshot(state, deadline)
            if name in tags or name in locks or len(tags) >= MAX_TAGS or len(locks) >= MAX_TAGS:
                raise TagError("Immutable, locked or full Large Git tag namespace")
            heads, _, _ = multi._snapshot(state, deadline)
            disk, _, _ = graph._inventory(state, deadline)
            prior = multi._walk_union(heads.values(), disk.get, deadline, limits=state.limits)
            _assert_targets({**tags, name: oid}, prior)
            graph._space(state.root, 4096)
            graph._allowed(authorize)
            _publish(state, name, oid, heads, tags, deadline, authorize, publication_guard)
    except (PermissionError, graph.PublicationUncertain, TagError):
        raise
    except (OSError, ValueError):
        raise TagError("Large Git tag publication refused") from None
