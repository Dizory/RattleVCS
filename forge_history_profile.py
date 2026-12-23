"""One-way, owner-gated activation of the Large Git extended history profile.

The caller supplies a repo from the Forge catalogue and holds its normal
repository writer guard. The optional publication guard keeps the live owner
check in its SQLite transaction through the atomic config rename and fsync.
Git ignores our ordinary metadata section; older Forge requires exact config
bytes and intentionally does not open a repository once it has this profile.
"""
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
from types import SimpleNamespace
import time

import forge_refs as refs


EXTENDED_CONFIG = (
    b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n"
    b"[extensions]\n\tobjectformat = sha1\n"
    b"[rattlevcs]\n\thistoryprofile = 1\n"
)
_MARK = ".rv-forge-registration"
_LOCK = "config.lock"
_HEAD = b"ref: refs/heads/main\n"
_PREFIX = re.compile(r"[a-f0-9]{2}", re.ASCII)


class ProfileError(ValueError):
    """The history profile could not be activated safely."""


class PublicationUncertain(ProfileError):
    """The new profile is visible, but its final durable commit is uncertain."""


def _stamp(info):
    return (refs.identity(info), info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(fd, mount, leaf, limit, *, private=False):
    with refs._leaf(fd, leaf, mount) as (opened, attrs):
        if attrs.st_size > limit or (private and attrs.st_mode & 0o077):
            raise ProfileError("Unsafe Large Git metadata")
        raw = os.read(opened, limit + 1)
        if len(raw) != attrs.st_size or _stamp(os.fstat(opened)) != _stamp(attrs):
            raise ProfileError("Large Git metadata changed")
        return raw, _stamp(attrs)


def _path(repo):
    from forge_auth import good_slug

    path = Path(repo).absolute()
    name = path.name
    if (path.parent.name != "repos" or not name.endswith(".git")
            or not good_slug(name[:-4]) or path.resolve(strict=True) != path):
        raise ProfileError("Expected an anchored Forge catalogue repository")
    return path


@contextmanager
def _anchored(path):
    with refs._dir(path.parent.parent) as (root, mount):
        with refs._dir("repos", at=root, mount=mount) as (directory, _):
            with refs._dir(path.name, at=directory, mount=mount) as (repo, _):
                yield repo, mount, ((mount,) + tuple(refs.identity(os.fstat(fd))
                                                    for fd in (root, directory, repo)))


def _config(fd, mount):
    from forge_large_tag_profile import EXTENDED_TAG_CONFIG, _describe

    found = _read(fd, mount, "config", len(EXTENDED_TAG_CONFIG))
    return found, _describe(found[0])


def _flags(repo):
    try:
        # Keep this pure read compatible with callers checking an ordinary or
        # classic Git repository before evaluating a profile activation.
        path = Path(repo).absolute()
        if path.resolve(strict=True) != path:
            raise ProfileError("Unsafe repository path")
        with refs._dir(path) as (fd, mount):
            return _config(fd, mount)[1]
    except OSError:
        raise ProfileError("Large Git profile is unavailable") from None


def is_extended(repo):
    """Recognize either exact, stock-Git-readable extended history marker."""
    pair = _flags(repo)
    return pair is not None and pair[0]


@dataclass(frozen=True)
class _Evidence:
    config: tuple
    registration: tuple
    head: tuple
    layout: tuple
    branches: tuple
    branch_dirs: tuple
    object_dirs: tuple
    tags: tuple


def _capture(path, fd, mount, deadline, *, with_lock=False):
    """Exact bounded layout and CAS evidence, using only anchored descriptors."""
    import forge_large_graph as graph
    import forge_large_multi as multi

    graph._check_time(deadline)
    entries = {"config", "HEAD", "objects", "refs", _MARK}
    if with_lock:
        entries.add(_LOCK)
    if graph._names(fd, len(entries)) != entries:
        raise ProfileError("Unsafe catalogue layout or existing configuration lock")
    config, flags = _config(fd, mount)
    mark = _read(fd, mount, _MARK, 128, private=True)
    if not re.fullmatch(re.escape(path.name[:-4].encode("ascii")) + rb":[a-f0-9]{64}", mark[0]):
        raise ProfileError("Invalid Forge catalogue registration")
    head = _read(fd, mount, "HEAD", len(_HEAD))
    if head[0] != _HEAD:
        raise ProfileError("Large Git HEAD must remain main")

    with ExitStack() as stack:
        def child(name, parent):
            opened, _ = stack.enter_context(refs._dir(name, at=parent, mount=mount))
            return opened

        obj, rd = child("objects", fd), child("refs", fd)
        entries = graph._names(obj, 258)
        if not {"info", "pack"} <= entries or any(not _PREFIX.fullmatch(n) for n in entries - {"info", "pack"}):
            raise ProfileError("Unrecognized Large Git object layout")
        if graph._names(rd, 2) != {"heads", "tags"}:
            raise ProfileError("Unexpected Large Git ref namespace")
        hd, tags, info, pack = child("heads", rd), child("tags", rd), child("info", obj), child("pack", obj)
        if any(graph._names(node, 1) for node in (info, pack)):
            raise ProfileError("Stored packs and alternates are not supported")
        heads, directories, locks = multi._snapshot(SimpleNamespace(heads=hd, mount=mount), deadline)
        if locks:
            raise ProfileError("Large Git has a pending ref lock")
        tag_evidence = []
        if flags is not None and flags[1]:
            from forge_large_tags import _snapshot_at

            known, tag_locks = _snapshot_at(tags, mount, deadline)
            if tag_locks:
                raise ProfileError("Large Git has a pending tag lock")
            for name, oid in sorted(known.items()):
                graph._check_time(deadline)
                row, stamp = _read(tags, mount, name, 41)
                if row != oid.encode("ascii") + b"\n":
                    raise ProfileError("Large Git tag evidence changed")
                tag_evidence.append((name, oid, stamp))
        elif graph._names(tags, 1):
            # Never silently adopt a tag found in an untagged profile, even
            # when it points to an existing verified commit.
            raise ProfileError("Unexpected tags in a tag-disabled profile")

        # Observe bounded fanout directory stamps, and close each immediately
        # instead of holding a descriptor for every existing object prefix.
        fans = []
        for prefix in sorted(entries - {"info", "pack"}):
            graph._check_time(deadline)
            with refs._dir(prefix, at=obj, mount=mount) as (fan, _):
                fans.append((prefix, _stamp(os.fstat(fan))))
        layout = tuple(_stamp(os.fstat(p)) for p in (obj, rd, hd, tags, info, pack))
    return _Evidence(config, mark, head, layout, tuple(heads.items()), tuple(sorted(directories)),
                     tuple(fans), tuple(tag_evidence))


def _validate_reachable(path, fd, mount, evidence, deadline):
    import forge_large_graph as graph
    import forge_large_multi as multi

    with graph._repo(path, multiref=True) as state:
        if state.mount != mount or refs.identity(os.fstat(state.root)) != refs.identity(os.fstat(fd)):
            raise ProfileError("Forge catalogue repository changed")
        disk, _, retained_files = graph._inventory(state, deadline)
        if retained_files != len(disk):
            raise ProfileError("Large Git has unrecovered object staging")
        heads = (oid for _, oid in evidence.branches)
        reachable = multi._walk_union(heads, disk.get, deadline, limits=state.limits)
        if any(oid not in reachable or reachable[oid].typ != b"commit" for _, oid, _ in evidence.tags):
            raise ProfileError("Large Git tag must select a branch-reachable commit")


def _unlink_ours(fd, owned):
    if owned is None:
        return
    try:
        entry = os.stat(_LOCK, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISREG(entry.st_mode) and refs.identity(entry) == owned:
            os.unlink(_LOCK, dir_fd=fd)
            os.fsync(fd)
    except OSError:
        pass  # An interruption may leave an operator-visible lock; do not adopt it.


def enable(repo, *, publication_guard=None):
    """Extend history of an existing Large Git repo, preserving its tag profile."""
    return _enable(repo, add_tags=False, publication_guard=publication_guard)


def _enable(repo, *, add_tags, publication_guard=None):
    import forge_large_graph as graph
    from forge_large_tag_profile import CLASSIC_TAG_CONFIG, EXTENDED_TAG_CONFIG, _describe

    if publication_guard is not None and not callable(publication_guard):
        raise ProfileError("Invalid Large Git profile publication guard")
    deadline = graph._until(time.monotonic() + graph.MAX_SECONDS)
    try:
        path = _path(repo)
        with _anchored(path) as (fd, mount, binding):
            original = _capture(path, fd, mount, deadline)
            flags = _describe(original.config[0])
            if flags is None:
                raise ProfileError("Enable Large Git before changing its profile")
            extended, tagged = flags
            if (tagged if add_tags else extended):
                return False
            if add_tags:
                wanted = EXTENDED_TAG_CONFIG if extended else CLASSIC_TAG_CONFIG
            else:
                wanted = EXTENDED_TAG_CONFIG if tagged else EXTENDED_CONFIG
            _validate_reachable(path, fd, mount, original, deadline)
            lock_fd = os.open(_LOCK, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                              | os.O_CLOEXEC, 0o600, dir_fd=fd)
            owned = None
            renamed = False
            try:
                with os.fdopen(lock_fd, "wb") as stream:
                    owned = refs.identity(os.fstat(stream.fileno()))
                    if stream.write(wanted) != len(wanted):
                        raise ProfileError("Short Large Git profile config write")
                    stream.flush()
                    os.fsync(stream.fileno())

                def check():
                    with _anchored(path) as (fresh, where, identity):
                        if identity != binding or where != mount:
                            raise ProfileError("Forge catalogue binding changed")
                        if _capture(path, fresh, where, deadline, with_lock=True) != original:
                            raise ProfileError("Large Git layout or config changed")
                        value, evidence = _read(fresh, where, _LOCK, len(wanted), private=True)
                        if value != wanted or evidence[0] != owned:
                            raise ProfileError("Large Git config lock changed")

                check()
                # The extended exporter never falls back to a named file
                # or a /tmp tmpfs. Refuse before publishing on an unsuitable
                # Forge filesystem, even if all config and object data is sound.
                if not add_tags:
                    graph.check_extended_spool(fd)
                try:
                    with (publication_guard() if publication_guard is not None else nullcontext()):
                        check()
                        graph._check_time(deadline)
                        os.replace(_LOCK, "config", src_dir_fd=fd, dst_dir_fd=fd)
                        renamed = True
                        owned = None
                        os.fsync(fd)
                except Exception:
                    if renamed:
                        raise PublicationUncertain("Large Git profile is visible; final durability is uncertain") from None
                    raise
                if not renamed:
                    raise ProfileError("Large Git profile publication guard did not commit")
                return True
            finally:
                _unlink_ours(fd, owned)
    except (ProfileError, PermissionError):
        raise
    except (OSError, graph.GraphError):
        raise ProfileError("Cannot safely activate the Large Git profile") from None
