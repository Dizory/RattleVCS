"""Private, bounded, branch-tip ZIP from Forge's verified Rattle object reader.

The caller supplies a currently authorized repository and holds its normal
repository guard. This helper neither authenticates users nor runs Git.
No working-tree paths are read or written, and LFS pointers are ordinary blobs.
"""

from dataclasses import dataclass
import io
import os
import re
import stat
import tempfile
import time
from typing import BinaryIO
import unicodedata
import zipfile

import forge_auth
import forge_git
import forge_refs


MAX_CONTENT_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = 18 * 1024 * 1024
MAX_FILES = 1024
MAX_ENTRIES = 2048
MAX_COMPONENT_BYTES = 255
MAX_PATH_BYTES = 4094
MAX_DEPTH = 64
_OID = re.compile(r"[0-9a-f]{40}", re.ASCII)
_DEVICES = {"con", "prn", "aux", "nul", "clock$", "conin$", "conout$"}
_SERIAL_DEVICE = re.compile(r"(?:com|lpt)[0-9¹²³]")
_WINDOWS_SPECIAL = frozenset('<>:"/\\|?*')
_UNSAFE_CATEGORIES = {"Cc", "Cf", "Cs"}


class ArchiveError(Exception):
    """Expected archive refusal with no private paths in the error message."""


class ArchiveConflict(ArchiveError):
    """The selected branch has a different tip than the requested snapshot."""


class ArchiveLimit(ArchiveError):
    """The content, work, pathname, or output budget was exhausted."""


class ArchiveUnsupported(ArchiveError):
    """A path or object is not safely representable in a portable ZIP."""


@dataclass(slots=True)
class SourceArchive:
    """A complete, seeked, private archive; close after the response."""

    file: BinaryIO
    size: int
    filename: str
    oid: str

    def close(self):
        self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _traceback):
        self.close()


class _BoundedZIPOutput:
    """Limit ZIP local headers, content, central directory, and trailers."""

    def __init__(self, file):
        self.file = file

    def write(self, data):
        if self.file.tell() + len(data) > MAX_ARCHIVE_BYTES:
            raise ArchiveLimit("ZIP size limit")
        return self.file.write(data)

    def tell(self):
        return self.file.tell()

    def seek(self, offset, whence=io.SEEK_SET):
        return self.file.seek(offset, whence)

    def flush(self):
        self.file.flush()


def _member_name(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_COMPONENT_BYTES:
        raise ArchiveUnsupported("Unsupported archive path")
    try:
        name = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ArchiveUnsupported("Unsupported archive path encoding") from None
    if (name.endswith((" ", ".")) or any(ch in _WINDOWS_SPECIAL for ch in name)
            or any(unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in name)):
        raise ArchiveUnsupported("Unsupported archive path")
    key = unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())
    stem = key.partition(".")[0].rstrip(" ")
    if key in {".", "..", ".git", "git~1"} or stem in _DEVICES or _SERIAL_DEVICE.fullmatch(stem):
        raise ArchiveUnsupported("Unsupported archive path")
    return name, key


def _entry(path, mode):
    is_dir = mode == b"40000"
    info = zipfile.ZipInfo(path + "/" if is_dir else path, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3  # Store POSIX mode bits, regardless of the runtime OS.
    info.compress_type = zipfile.ZIP_STORED
    perm = 0o755 if mode in (b"40000", b"100755") else 0o644
    if is_dir:
        info.external_attr = ((stat.S_IFDIR | perm) << 16) | 0x10
    else:
        info.external_attr = (stat.S_IFREG | perm) << 16
    return info


class _TreeWriter:
    def __init__(self, repo, archive):
        self.repo = repo
        self.archive = archive
        self.entries = 0
        self.files = 0
        self.content_bytes = 0

    def _time(self):
        if time.monotonic() > self.repo.deadline:
            raise ArchiveLimit("Archive work deadline")

    def walk(self, tree, parent="", depth=0, ancestors=frozenset()):
        self._time()
        if tree in ancestors:
            raise ArchiveUnsupported("Invalid tree ancestry")
        ancestors = ancestors | {tree}
        normalized_names = set()
        for mode, raw, target in self.repo.tree(tree):
            self._time()
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                raise ArchiveLimit("Too many archive entries")
            name, key = _member_name(raw)
            if key in normalized_names:
                raise ArchiveUnsupported("Archive path collision")
            normalized_names.add(key)
            path = f"{parent}/{name}" if parent else name
            if depth >= MAX_DEPTH or len(path.encode("utf-8")) > MAX_PATH_BYTES:
                raise ArchiveLimit("Archive path budget")
            if mode == b"40000":
                self.archive.writestr(_entry(path, mode), b"")
                self.walk(target, path, depth + 1, ancestors)
            elif mode in (b"100644", b"100755"):
                self.files += 1
                if self.files > MAX_FILES:
                    raise ArchiveLimit("Too many archived files")
                kind, content = self.repo.get(target)
                self._time()
                if kind != b"B" or not isinstance(content, bytes):
                    raise ArchiveUnsupported("Unsupported archive object")
                self.content_bytes += len(content)
                if self.content_bytes > MAX_CONTENT_BYTES:
                    raise ArchiveLimit("Source content too large")
                self.archive.writestr(_entry(path, mode), content)
            else:
                raise ArchiveUnsupported("Unsupported archive entry type")


def build(root, slug, branch, expected_oid):
    """Build a complete ZIP of exactly the current selected branch tip.

    The caller must enforce repo-scoped authorization and ref consistency
    under the server's transaction guard. A stale pin never reads arbitrary
    objects. The caller must close the returned private file after streaming.
    """
    if not forge_auth.good_slug(slug) or not forge_refs.good_branch(branch):
        raise ValueError("Invalid archive selection")
    if not isinstance(expected_oid, str) or not _OID.fullmatch(expected_oid) or expected_oid == "0" * 40:
        raise ValueError("Invalid archive pin")
    try:
        repo = forge_git._ReadRepository(forge_git.repo_path(root, slug))
    except ValueError:
        raise ArchiveUnsupported("Repository cannot be archived") from None
    tip = repo.refs.get(branch)
    if tip is None:
        raise FileNotFoundError("Branch has no commit")
    if tip != expected_oid:
        raise ArchiveConflict("Branch tip changed")
    output = tempfile.TemporaryFile(mode="w+b")
    try:
        try:
            tree, _, _ = repo.get_commit(tip)
            with zipfile.ZipFile(_BoundedZIPOutput(output), "w", allowZip64=False,
                                 compression=zipfile.ZIP_STORED) as archive:
                _TreeWriter(repo, archive).walk(tree)
        except (ValueError, KeyError, zipfile.LargeZipFile):
            raise ArchiveUnsupported("Unsupported archive objects") from None
        if time.monotonic() > repo.deadline:
            raise ArchiveLimit("Archive work deadline")
        size = output.seek(0, os.SEEK_END)
        if size > MAX_ARCHIVE_BYTES:
            raise ArchiveLimit("ZIP size limit")
        output.seek(0)
        return SourceArchive(output, size, f"{slug}-{tip[:12]}.zip", tip)
    except BaseException:
        output.close()
        raise
