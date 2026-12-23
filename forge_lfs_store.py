"""Private, bounded, per-repository file store for standard Git LFS objects.

The caller supplies an authenticated, authorized repository slug and a reader
limited to the request body and socket deadline. The volume's installation
binding is checked by the pilot; this module owns only its /lfs/store child.
"""
from contextlib import ExitStack, contextmanager, nullcontext
import fcntl
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import stat
import time

MiB = 1024 * 1024
MAX_OBJECT_BYTES = 64 * MiB
MAX_OBJECT = MAX_OBJECT_BYTES
REPO_QUOTA_BYTES = 256 * MiB
GLOBAL_QUOTA_BYTES = 512 * MiB
FREE_FLOOR_BYTES = 64 * MiB
MAX_REPOS = 256
MAX_REPO_OBJECTS = 256
MAX_GLOBAL_OBJECTS = 1024
CHUNK_BYTES = 256 * 1024
UPLOAD_SECONDS = 180
MARKER = ".rv-lfs-object-store-v1"
MARK = b"RattleVCS Forge: private per-repository LFS objects v1\n"
LOCK = ".rv-lfs-writer.lock"
STAGE = "staging"
REPOS = "repos"
_ENTRIES = {MARKER, LOCK, STAGE, REPOS}
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_OID = re.compile(r"[a-f0-9]{64}", re.ASCII)
_PART = re.compile(r"([a-z0-9-]{1,63})\.([a-f0-9]{64})\.part", re.ASCII)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class LFSError(RuntimeError):
    """Expected, non-disclosing LFS failure."""


class LFSIntegrity(LFSError):
    """Invalid object request or mismatched body."""


class LFSQuota(LFSError):
    """Per-repository, aggregate, or free-space limit reached."""


class LFSBusy(LFSError):
    """A writer is already active; retry later."""


class LFSStorage(LFSError):
    """Unsafe or damaged volume, or interrupted publication requiring review."""


def good_slug(value):
    return isinstance(value, str) and len(value) <= 63 and bool(_SLUG.fullmatch(value))


def good_oid(value):
    return isinstance(value, str) and len(value) == 64 and bool(_OID.fullmatch(value))


def good_size(value):
    return type(value) is int and 0 <= value <= MAX_OBJECT_BYTES


def _args(slug, oid, size=None):
    if not good_slug(slug) or not good_oid(oid) or (size is not None and not good_size(size)):
        raise LFSIntegrity("invalid LFS repository, object ID, or size")


def _root_path(root):
    path = Path(root).absolute()
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise LFSStorage("LFS volume root cannot be verified") from None
    _storage(os.geteuid() != 0 and resolved == path)
    return path


def _storage(ok):
    if not ok:
        raise LFSStorage("unsafe or unexpected LFS storage state")


def _names(fd, count):
    names = []
    with os.scandir(fd) as entries:
        for entry in entries:
            _storage(len(names) < count)
            names.append(entry.name)
    return names


def _mount(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        for row in info.read(8192).splitlines():
            if row.startswith(b"mnt_id:"):
                value = row.partition(b":")[2].strip()
                if value.isdigit():
                    return int(value)
                break
    raise LFSStorage("LFS volume mount identity unavailable")


def _owned(info, mode, kind):
    _storage(kind(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_gid == os.getegid() and stat.S_IMODE(info.st_mode) in mode)


@contextmanager
def _dir(name, *, at=None, mount=None):
    fd = os.open(name, _DIR_FLAGS, dir_fd=at)
    try:
        _owned(os.fstat(fd), (0o700,), stat.S_ISDIR)
        _storage(mount is None or _mount(fd) == mount)
        yield fd
    finally:
        os.close(fd)


def _identity(info):
    return info.st_dev, info.st_ino


@contextmanager
def _file(fd, name, mount, *, modes=(0o400,), links=(1,)):
    opened = os.open(name, _READ_FLAGS, dir_fd=fd)
    try:
        info = os.fstat(opened)
        _owned(info, modes, stat.S_ISREG)
        _storage(info.st_nlink in links and _mount(opened) == mount)
        with os.fdopen(opened, "rb", closefd=False) as file:
            yield file, info
    finally:
        os.close(opened)


def _write_new(fd, name, body, mode):
    opened = os.open(name, _CREATE_FLAGS, 0o600, dir_fd=fd)
    with os.fdopen(opened, "wb") as file:
        file.write(body)
        file.flush()
        os.fchmod(file.fileno(), mode)
        os.fsync(file.fileno())


def _limit(deadline):
    ceiling = time.monotonic() + UPLOAD_SECONDS
    if deadline is None:
        return ceiling
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise LFSIntegrity("invalid LFS upload deadline")
    return min(ceiling, deadline)


def _remaining(deadline):
    if time.monotonic() >= deadline:
        raise LFSBusy("LFS upload time limit reached")


def _digest(reader, size, deadline, writer=None):
    """Read exactly size bytes; never block looking past an HTTP message."""
    left = size
    digest = hashlib.sha256()
    while left:
        _remaining(deadline)
        amount = min(left, CHUNK_BYTES)
        chunk = reader.read(amount)
        _remaining(deadline)
        if not isinstance(chunk, bytes) or not 1 <= len(chunk) <= amount:
            raise LFSIntegrity("LFS body does not match the declared size")
        digest.update(chunk)
        if writer is not None:
            writer.write(chunk)
        left -= len(chunk)
    return digest.hexdigest()


class LFSStore:
    """One installation's immutable LFS objects, without cross-repo lookup or dedup."""

    def __init__(self, root, *, repo_quota=REPO_QUOTA_BYTES, global_quota=GLOBAL_QUOTA_BYTES,
                 free_floor=FREE_FLOOR_BYTES, repo_objects=MAX_REPO_OBJECTS,
                 global_objects=MAX_GLOBAL_OBJECTS, repositories=MAX_REPOS):
        self.root = _root_path(root)
        for value, maximum in (
            (repo_quota, REPO_QUOTA_BYTES), (global_quota, GLOBAL_QUOTA_BYTES),
            (repo_objects, MAX_REPO_OBJECTS), (global_objects, MAX_GLOBAL_OBJECTS),
            (repositories, MAX_REPOS),
        ):
            _storage(type(value) is int and 0 < value <= maximum)
        _storage(type(free_floor) is int and 0 <= free_floor <= GLOBAL_QUOTA_BYTES)
        try:
            with _dir(self.root) as root_fd:
                self._root_identity = (_identity(os.fstat(root_fd)), _mount(root_fd))
        except OSError:
            raise LFSStorage("LFS volume root cannot be opened safely") from None
        self.repo_quota, self.global_quota = repo_quota, global_quota
        self.free_floor, self.repo_objects = free_floor, repo_objects
        self.global_objects, self.repositories = global_objects, repositories
        self.recover()

    @classmethod
    def initialize(cls, root, **limits):
        """Create only on a verified empty child directory; valid layout is reusable."""
        root = _root_path(root)
        with _dir(root) as fd:
            names = set(_names(fd, len(_ENTRIES)))
            if not names:
                # The durable marker is last. A partial nonempty layout after a
                # failed bootstrap is never silently adopted or initialized again.
                _write_new(fd, LOCK, b"", 0o600)
                for name in (STAGE, REPOS):
                    os.mkdir(name, 0o700, dir_fd=fd)
                    with _dir(name, at=fd, mount=_mount(fd)) as child:
                        os.fsync(child)
                _write_new(fd, MARKER, MARK, 0o400)
                os.fsync(fd)
            else:
                _storage(names == _ENTRIES)
        return cls(root, **limits)

    @contextmanager
    def _layout(self):
        with _dir(self.root) as root_fd:
            mount = _mount(root_fd)
            _storage((_identity(os.fstat(root_fd)), mount) == self._root_identity)
            _storage(set(_names(root_fd, len(_ENTRIES))) == _ENTRIES)
            with _file(root_fd, MARKER, mount) as (marker, _):
                _storage(marker.read(len(MARK) + 1) == MARK)
            with _dir(REPOS, at=root_fd, mount=mount) as repos, _dir(STAGE, at=root_fd, mount=mount) as stage:
                yield root_fd, mount, repos, stage

    @contextmanager
    def _writer(self, root, mount):
        with _file(root, LOCK, mount, modes=(0o600,)) as (lock, info):
            _storage(info.st_size == 0)
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise LFSBusy("another LFS upload is active") from None
            yield

    def _inventory(self, repos, mount, target):
        total_bytes, total_objects, target_bytes, target_objects, exists = 0, 0, 0, 0, False
        names = _names(repos, self.repositories)
        for slug in names:
            _storage(good_slug(slug))
            with _dir(slug, at=repos, mount=mount) as directory:
                number = amount = 0
                for oid in _names(directory, self.repo_objects):
                    _storage(good_oid(oid))
                    with _file(directory, oid, mount) as (_, info):
                        _storage(good_size(info.st_size))
                        amount += info.st_size
                        number += 1
                        total_bytes += info.st_size
                        total_objects += 1
                    _storage(total_bytes <= self.global_quota and total_objects <= self.global_objects)
                _storage(amount <= self.repo_quota)
                if slug == target:
                    target_bytes, target_objects, exists = amount, number, True
        return total_bytes, total_objects, target_bytes, target_objects, exists, len(names)

    def _clear_stage(self, repos, stage, mount):
        names = _names(stage, 1)
        if not names:
            return
        part = names[0]
        entry = _PART.fullmatch(part)
        _storage(entry is not None and good_slug(entry[1]))
        slug, oid = entry.groups()
        with _file(stage, part, mount, modes=(0o600, 0o400), links=(1, 2)) as (file, info):
            _storage(good_size(info.st_size))
            if info.st_nlink == 2:
                # Collision-safe publish is link-then-unlink. A durable final
                # entry in this exact slot/inode is the only permitted peer.
                _storage(stat.S_IMODE(info.st_mode) == 0o400)
                try:
                    with _dir(slug, at=repos, mount=mount) as directory:
                        with _file(directory, oid, mount, links=(2,)) as (_, final):
                            _storage(_identity(final) == _identity(info))
                            digest = _digest(file, info.st_size, _limit(None))
                            _storage(hmac.compare_digest(digest, oid))
                        os.fsync(directory)
                except FileNotFoundError:
                    raise LFSStorage("unknown link in interrupted LFS publication") from None
            current = os.stat(part, dir_fd=stage, follow_symlinks=False)
            _storage(_identity(current) == _identity(info) and current.st_nlink == info.st_nlink)
            os.unlink(part, dir_fd=stage)
            os.fsync(stage)

    def recover(self):
        """Recover only the one reserved staging entry under the writer lock."""
        try:
            with self._layout() as (root, mount, repos, stage), self._writer(root, mount):
                self._clear_stage(repos, stage, mount)
                self._inventory(repos, mount, None)
        except OSError:
            raise LFSStorage("LFS storage cannot be verified") from None

    @contextmanager
    def open(self, slug, oid, expected_size=None):
        """Yield one immutable regular-file descriptor and its exact size."""
        _args(slug, oid, expected_size)
        with ExitStack() as resources:
            try:
                _root, mount, repos, _stage = resources.enter_context(self._layout())
            except OSError:
                raise LFSStorage("LFS storage cannot be verified") from None
            try:
                directory = resources.enter_context(_dir(slug, at=repos, mount=mount))
                file, info = resources.enter_context(_file(directory, oid, mount))
            except FileNotFoundError:
                raise FileNotFoundError("LFS object not found") from None
            except OSError:
                raise LFSStorage("LFS object cannot be opened safely") from None
            _storage(good_size(info.st_size))
            if expected_size is not None and info.st_size != expected_size:
                raise LFSIntegrity("stored LFS size does not match the request")
            # Leave caller I/O errors untouched (notably a client disconnect).
            yield file, info.st_size

    def _existing(self, repos, mount, slug, oid):
        try:
            with _dir(slug, at=repos, mount=mount) as directory, _file(directory, oid, mount) as (_, info):
                _storage(good_size(info.st_size))
                return info.st_size
        except FileNotFoundError:
            return None

    def size(self, slug, oid):
        """Return size if present in this repository only."""
        try:
            with self.open(slug, oid) as (_, size):
                return size
        except FileNotFoundError:
            return None

    stat = size

    def _has_space(self, fd, extra=0):
        info = os.fstatvfs(fd)
        if info.f_bavail * info.f_frsize < self.free_floor + extra:
            raise LFSQuota("insufficient free space on the LFS volume")

    def upload(self, slug, oid, size, stream, *, deadline=None, publication_guard=None):
        """Verify and atomically publish one object. False means a verified duplicate."""
        _args(slug, oid, size)
        if size is None:
            raise LFSIntegrity("missing LFS object size")
        until = _limit(deadline)
        guard = publication_guard if publication_guard is not None else nullcontext
        try:
            with self._layout() as (root, mount, repos, stage), self._writer(root, mount):
                self._clear_stage(repos, stage, mount)
                existing = self._existing(repos, mount, slug, oid)
                if existing is not None:
                    if existing != size or not hmac.compare_digest(_digest(stream, size, until), oid):
                        raise LFSIntegrity("duplicate LFS upload does not match object")
                    with guard():
                        _remaining(until)
                    return False
                all_bytes, all_objects, repo_bytes, repo_objects, exists, total_repos = self._inventory(repos, mount, slug)
                if (all_bytes + size > self.global_quota or all_objects >= self.global_objects
                        or repo_bytes + size > self.repo_quota or repo_objects >= self.repo_objects
                        or (not exists and total_repos >= self.repositories)):
                    raise LFSQuota("LFS storage quota reached")
                self._has_space(root, size)
                _remaining(until)
                part = f"{slug}.{oid}.part"
                fd = os.open(part, _CREATE_FLAGS, 0o600, dir_fd=stage)
                owned, linked = None, False
                try:
                    with os.fdopen(fd, "wb") as file:
                        info = os.fstat(file.fileno())
                        owned = _identity(info)
                        _owned(info, (0o600,), stat.S_ISREG)
                        _storage(info.st_nlink == 1 and _mount(file.fileno()) == mount)
                        if not hmac.compare_digest(_digest(stream, size, until, file), oid):
                            raise LFSIntegrity("LFS upload digest does not match object ID")
                        file.flush()
                        _storage(os.fstat(file.fileno()).st_size == size)
                        os.fchmod(file.fileno(), 0o400)
                        os.fsync(file.fileno())
                    # The verified staging name must itself survive before
                    # atomically linking the public name. Recovery can then
                    # distinguish a fully verified two-link publication.
                    os.fsync(stage)
                    with guard():
                        _remaining(until)
                        self._has_space(root)
                        current = os.stat(part, dir_fd=stage, follow_symlinks=False)
                        _storage(_identity(current) == owned and current.st_nlink == 1)
                        if not exists:
                            os.mkdir(slug, 0o700, dir_fd=repos)
                            os.fsync(repos)
                        with _dir(slug, at=repos, mount=mount) as directory:
                            # link(2) itself refuses to overwrite an existing
                            # file or symlink. Both branches of crash recovery
                            # are verified before the staging name is removed.
                            os.link(part, oid, src_dir_fd=stage, dst_dir_fd=directory, follow_symlinks=False)
                            linked = True
                            os.fsync(directory)
                        os.unlink(part, dir_fd=stage)
                        os.fsync(stage)
                    return True
                finally:
                    if not linked and owned is not None:
                        try:
                            current = os.stat(part, dir_fd=stage, follow_symlinks=False)
                            _storage(_identity(current) == owned and current.st_nlink == 1)
                            os.unlink(part, dir_fd=stage)
                            os.fsync(stage)
                        except FileNotFoundError:
                            pass
        except PermissionError:
            # Publication may use the caller's live ACL transaction.
            raise
        except OSError:
            raise LFSStorage("LFS upload could not be published safely") from None

    put = upload
