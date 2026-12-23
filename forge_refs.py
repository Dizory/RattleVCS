"""Bounded loose ref access for a private Forge bare repository (Linux).

The published branch subset is case-sensitive ASCII with slash-separated
components; it is not every spelling accepted by git-check-ref-format. Native
object/pack validation and the legacy flat packed-refs parser are independent.
Callers must hold Forge's repo guard for writes and ref-consistent snapshots.
"""

from contextlib import contextmanager, ExitStack
import errno
import os
from pathlib import Path
import re
import stat
import time

MAX_BRANCH_BYTES = 192
MAX_BRANCH_COMPONENTS = 8
MAX_COMPONENT_BYTES = 64
PREFIX = b"refs/heads/"
_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
_REPO_LEAF = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.git\Z", re.ASCII)
_OID_ROW = re.compile(rb"[0-9a-f]{40}\n\Z")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def good_branch(branch):
    if not isinstance(branch, str) or not 1 <= len(branch) <= MAX_BRANCH_BYTES or branch == "HEAD":
        return False
    components = branch.split("/")
    return len(components) <= MAX_BRANCH_COMPONENTS and all(_COMPONENT.fullmatch(part) for part in components)


def good_wire_branch(ref):
    if not isinstance(ref, bytes) or not ref.startswith(PREFIX):
        return False
    try:
        return good_branch(ref[len(PREFIX):].decode("ascii"))
    except UnicodeDecodeError:
        return False


def name_conflict(name, names):
    return any(prior != name and (prior.startswith(name + "/") or name.startswith(prior + "/"))
               for prior in names)


def _mount(fd):
    # st_dev alone does not distinguish same-filesystem bind mounts. Linux
    # fdinfo identifies the mount for the actual open descriptor. If mount
    # identity is unavailable, fail closed; this doesn't touch the live path.
    try:
        with open(f"/proc/self/fdinfo/{fd}", "rb") as file:
            for row in file.read(4096).splitlines():
                if row.startswith(b"mnt_id:"):
                    value = row.partition(b":")[2].strip()
                    if value.isdigit():
                        return int(value)
                    break
    except OSError:
        pass
    raise OSError(errno.ENOTSUP, "ref mount identity unavailable")


def _directory(fd, mount=None):
    data = os.fstat(fd)
    observed = _mount(fd)
    if (not stat.S_ISDIR(data.st_mode) or data.st_uid != os.geteuid() or data.st_mode & 0o022
            or (mount is not None and observed != mount)):
        raise OSError(errno.EINVAL, "unsafe ref directory")
    return observed


@contextmanager
def _dir(path, *, at=None, mount=None):
    fd = os.open(path, _DIR_FLAGS, dir_fd=at)
    try:
        yield fd, _directory(fd, mount)
    finally:
        os.close(fd)


def check_repo(root, leaf):
    """Verify repos/<fixed-valid-slug>.git stays on this Forge volume."""
    if not isinstance(leaf, str) or not _REPO_LEAF.fullmatch(leaf):
        raise ValueError("unsafe repository name")
    with _dir(root) as (root_fd, mount), _dir("repos", at=root_fd, mount=mount) as (repos_fd, _):
        with _dir(leaf, at=repos_fd, mount=mount):
            pass


@contextmanager
def _heads(refs, repo=None):
    refs = Path(refs)
    repo = refs.parent.parent if repo is None else Path(repo)
    if refs != repo / "refs" / "heads":
        raise ValueError("unsupported ref root")
    with _dir(repo) as (repo_fd, mount), _dir("refs", at=repo_fd, mount=mount) as (refs_fd, _):
        with _dir("heads", at=refs_fd, mount=mount) as (heads_fd, _):
            yield heads_fd, mount


def identity(data):
    return data.st_dev, data.st_ino


@contextmanager
def parent(refs, branch, *, create=False, repo=None):
    """Yield the open containing directory and basename; no path traversal.

    If creating, sync namespaces before publication and remove only empty
    directories created by this call, never any directory owned by a peer.
    """
    if not good_branch(branch):
        raise ValueError("unsupported branch name")
    parts = branch.split("/")
    made = []
    with _heads(refs, repo) as (fd, mount), ExitStack() as stack:
        try:
            for name in parts[:-1]:
                up = fd
                created = False
                if create:
                    try:
                        os.mkdir(name, mode=0o700, dir_fd=up)
                        status = os.stat(name, dir_fd=up, follow_symlinks=False)
                        made.append((up, name, identity(status)))
                        created = True
                    except FileExistsError:
                        pass
                fd, _ = stack.enter_context(_dir(name, at=up, mount=mount))
                if created:
                    if identity(os.fstat(fd)) != made[-1][2]:
                        raise OSError(errno.ESTALE, "ref namespace changed")
                    os.fsync(fd)
                    os.fsync(up)
            yield fd, parts[-1]
        finally:
            for up, name, original in reversed(made):
                try:
                    current = os.stat(name, dir_fd=up, follow_symlinks=False)
                    if stat.S_ISDIR(current.st_mode) and identity(current) == original:
                        os.rmdir(name, dir_fd=up)
                        os.fsync(up)
                except OSError:
                    pass  # Successful publication leaves a nonempty directory.


def check_parent_identity(refs, name, fd):
    with parent(refs, name) as (current, _):
        if identity(os.fstat(current)) != identity(os.fstat(fd)) or _mount(current) != _mount(fd):
            raise OSError(errno.ESTALE, "ref parent changed")


@contextmanager
def _leaf(fd, name, mount):
    leaf_fd = os.open(name, _READ_FLAGS, dir_fd=fd)
    try:
        info = os.fstat(leaf_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o022 or _mount(leaf_fd) != mount):
            raise OSError(errno.EINVAL, "unsafe ref file")
        yield leaf_fd, info
    finally:
        os.close(leaf_fd)


def _read_at(fd, name, mount):
    with _leaf(fd, name, mount) as (leaf_fd, info):
        raw = os.read(leaf_fd, 42)
        if info.st_size != 41 or not _OID_ROW.fullmatch(raw) or raw == b"0" * 40 + b"\n":
            raise ValueError("malformed loose branch ref")
        return raw[:-1], info


def read_loose(refs, branch, *, sync=False):
    """Return (raw OID, device, inode), or None for a missing loose branch."""
    try:
        with parent(refs, branch) as (fd, name):
            value, info = _read_at(fd, name, _mount(fd))
            if sync:
                os.fsync(fd)
                check_parent_identity(refs, branch, fd)
                actual = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(actual.st_mode) or identity(actual) != identity(info):
                    raise OSError(errno.ESTALE, "ref changed during verification")
            return value, *identity(info)
    except FileNotFoundError:
        return None


def loose_branches(refs, *, ref_limit, entry_limit, deadline):
    """Return loose branch map and path prefixes, with bounded traversal."""
    output, directories, visited = {}, set(), 0

    def walk(fd, mount, prefix=""):
        nonlocal visited
        with os.scandir(fd) as values:
            for ent in values:
                visited += 1
                if visited > entry_limit or time.monotonic() > deadline:
                    raise ValueError("branch tree exceeds read budget")
                name = prefix + ent.name
                if ent.name.endswith(".lock") and good_branch(name[:-5]):
                    # Visible lockfiles are neither branch pointers nor an
                    # excuse to disregard suspicious links/special files.
                    with _leaf(fd, ent.name, mount):
                        pass
                    continue
                if not good_branch(name):
                    raise ValueError("unsupported branch name in ref tree")
                if ent.is_dir(follow_symlinks=False):
                    if name.count("/") + 1 >= MAX_BRANCH_COMPONENTS or len(name) + 2 > MAX_BRANCH_BYTES:
                        raise ValueError("ref namespace exceeds depth/length budget")
                    directories.add(name)
                    with _dir(ent.name, at=fd, mount=mount) as (child, _):
                        walk(child, mount, name + "/")
                    continue
                if len(output) >= ref_limit:
                    raise ValueError("too many loose branch refs")
                oid, _ = _read_at(fd, ent.name, mount)
                output[name] = oid.decode("ascii")

    with _heads(refs) as (fd, mount):
        walk(fd, mount)
    return output, directories
