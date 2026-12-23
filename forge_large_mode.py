"""Canonical empty-repository opt-in for the ordinary Git large-file pilot.

Pass a repository path resolved by the Forge catalogue. The owner route must
hold the same per-repository guard as Git receive and ref mutations throughout
activation; do not make out-of-band writes to a running Forge repository.
There is no reverse conversion here, and no existing object is ever modified.
"""

from contextlib import ExitStack
from io import DEFAULT_BUFFER_SIZE
import os
from pathlib import Path
import re
import stat

from forge_auth import good_slug
from forge_history_profile import EXTENDED_CONFIG
from forge_large_tag_profile import CLASSIC_TAG_CONFIG, EXTENDED_TAG_CONFIG
import forge_refs


NORMAL_CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
STREAM_CONFIG = (b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n"
                 b"[extensions]\n\tobjectformat = sha1\n")
_STANDARD_HEAD = b"ref: refs/heads/main\n"
_BASE_ENTRIES = frozenset(("config", "HEAD", "objects", "refs"))
_LOCK = "config.lock"
_MAX_ROOT_FILE = len(EXTENDED_TAG_CONFIG)
_REGISTRATION = ".rv-forge-registration"
_MAX_REGISTRATION = 63 + 1 + 64
_NONCE = re.compile(rb"[0-9a-f]{64}")


class LargeModeError(ValueError):
    """Unrecognized/unsafe layout or unsuitable repository; do not convert."""


class LargeModeDurabilityError(LargeModeError):
    """The new marker is visible but its rename could not be made durable."""


def _identity(info):
    return info.st_dev, info.st_ino


def _read(fd, mount, name, *, limit=_MAX_ROOT_FILE, private=False):
    with forge_refs._leaf(fd, name, mount) as (leaf, status):
        if status.st_size > limit or (private and status.st_mode & 0o077):
            raise LargeModeError("unrecognized bare repository metadata")
        with os.fdopen(os.dup(leaf), "rb", buffering=DEFAULT_BUFFER_SIZE) as stream:
            raw = stream.read(limit + 1)
        if len(raw) != status.st_size:
            raise LargeModeError("repository metadata changed")
        return raw, _identity(status)


def _configuration(fd, mount):
    raw, identity = _read(fd, mount, "config")
    if raw not in (NORMAL_CONFIG, STREAM_CONFIG, EXTENDED_CONFIG, CLASSIC_TAG_CONFIG, EXTENDED_TAG_CONFIG):
        raise LargeModeError("unrecognized bare repository configuration")
    return raw != NORMAL_CONFIG, identity


def _entries(fd, expected, *, optional=()):
    pending = set(expected)
    seen_optional = set()
    # The first extra entry fails immediately, even for an enormous directory.
    with os.scandir(fd) as values:
        for entry in values:
            if entry.name in optional and entry.name not in seen_optional:
                seen_optional.add(entry.name)
            elif entry.name in pending:
                pending.remove(entry.name)
            else:
                raise LargeModeError("repository is not empty or has unfamiliar metadata")
    if pending:
        raise LargeModeError("incomplete bare repository layout")
    return seen_optional


def _assert_empty(repo, fd, mount, *, with_lock=False):
    expected = _BASE_ENTRIES | {_LOCK} if with_lock else _BASE_ENTRIES
    optional = _entries(fd, expected, optional=(_REGISTRATION,))
    registration = None
    if _REGISTRATION in optional:
        filename = Path(repo).name
        slug = filename.removesuffix(".git")
        if not filename.endswith(".git") or not good_slug(slug):
            raise LargeModeError("unexpected Forge repository name")
        registration = _read(fd, mount, _REGISTRATION, limit=_MAX_REGISTRATION, private=True)
        actual_slug, sep, nonce = registration[0].partition(b":")
        if actual_slug != slug.encode("ascii") or sep != b":" or not _NONCE.fullmatch(nonce):
            raise LargeModeError("invalid Forge registration marker")
    head, _ = _read(fd, mount, "HEAD")
    if head != _STANDARD_HEAD:
        raise LargeModeError("repository HEAD is not main")
    with ExitStack() as stack:
        objects, _ = stack.enter_context(forge_refs._dir("objects", at=fd, mount=mount))
        refs, _ = stack.enter_context(forge_refs._dir("refs", at=fd, mount=mount))
        _entries(objects, ("info", "pack"))
        _entries(refs, ("heads", "tags"))
        for parent, paths in ((objects, ("info", "pack")), (refs, ("heads", "tags"))):
            for name in paths:
                with forge_refs._dir(name, at=parent, mount=mount) as (dir_fd, _):
                    _entries(dir_fd, ())
    return registration


def mode(repo):
    """Return False for exact normal config, True for any exact Large Git profile.

    No Git config parsing, includes, or extension guessing. When in doubt,
    fail closed rather than routing a noncanonical repository to either engine.
    """
    try:
        with forge_refs._dir(repo) as (fd, mount):
            active, _ = _configuration(fd, mount)
            return active
    except OSError as exc:
        raise LargeModeError("cannot read bare repository configuration safely") from exc


def can_activate(repo):
    """Best-effort Settings visibility. The owner POST must recheck under lock."""
    try:
        with forge_refs._dir(repo) as (fd, mount):
            active, _ = _configuration(fd, mount)
            if active:
                return False
            _assert_empty(repo, fd, mount)
            return True
    except (OSError, LargeModeError):
        return False


def _remove_ours(fd, identity):
    try:
        found = os.stat(_LOCK, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISREG(found.st_mode) and _identity(found) == identity:
            os.unlink(_LOCK, dir_fd=fd)
    except OSError:
        pass  # The route fails closed; never remove a peer's lock on cleanup.


def _activate_at(repo, fd, mount):
    active, config_identity = _configuration(fd, mount)
    if active:
        return False
    registration = _assert_empty(repo, fd, mount)

    lock_fd = os.open(_LOCK, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | os.O_CLOEXEC, 0o600, dir_fd=fd)
    owned = None
    try:
        with os.fdopen(lock_fd, "wb") as stream:
            owned = _identity(os.fstat(stream.fileno()))
            stream.write(STREAM_CONFIG)
            stream.flush()
            os.fsync(stream.fileno())

        if _assert_empty(repo, fd, mount, with_lock=True) != registration:
            raise LargeModeError("Forge registration marker changed")
        if _configuration(fd, mount) != (False, config_identity):
            raise LargeModeError("repository configuration changed")
        with forge_refs._dir(repo, mount=mount) as (fresh, _):
            if _identity(os.fstat(fresh)) != _identity(os.fstat(fd)):
                raise LargeModeError("repository directory changed")
        raw, current_lock = _read(fd, mount, _LOCK)
        if raw != STREAM_CONFIG or current_lock != owned:
            raise LargeModeError("repository configuration lock changed")

        os.replace(_LOCK, "config", src_dir_fd=fd, dst_dir_fd=fd)
        owned = None
        try:
            os.fsync(fd)
        except OSError as exc:
            raise LargeModeDurabilityError("pilot marker is present but directory fsync failed") from exc
        return True
    finally:
        if owned is not None:
            _remove_ours(fd, owned)


def activate(repo):
    """Install the canonical pilot config atomically; False if already enabled.

    Expected safety failures leave configuration and data intact. A failure
    after a successful rename raises LargeModeDurabilityError instead of
    asserting that the previous mode is still present or the change durable.
    """
    try:
        with forge_refs._dir(repo) as (fd, mount):
            return _activate_at(repo, fd, mount)
    except OSError as exc:
        raise LargeModeError("cannot change bare repository configuration safely") from exc
