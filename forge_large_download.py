"""Private, bounded raw-file and ZIP downloads for a pinned Large Git branch.

Call beneath Forge's authorized per-repository guard. Nothing is selectable
by an arbitrary blob OID or a working-tree path. Object bytes go only into
anonymous bounded staging; only a completely verified result is returned.
The HTTP caller closes it and rechecks the same branch and live grant before
sending headers. Neither preparation path invokes system Git.
"""
from contextlib import ExitStack
import errno
import math
import os
import stat
import tempfile
import time
import zipfile

import forge_auth
import forge_large_browse as browse
import forge_large_graph as graph
import forge_refs as refs
from forge_source_archive import (
    ArchiveConflict, ArchiveError, ArchiveLimit, ArchiveUnsupported, SourceArchive,
    MAX_DEPTH, MAX_ENTRIES, MAX_FILES, MAX_PATH_BYTES,
    _entry, _member_name,
)

MIB = 1024 * 1024
RAW = 32 * MIB
CONTENT = 56 * MIB
ARCHIVE = 64 * MIB
WORK_SECONDS = 60
_REGULAR = (b"100644", b"100755")


class ArchiveUnavailable(ArchiveError):
    """The stored Large Git snapshot or a private spool could not be verified."""


def _time(until):
    if time.monotonic() >= until:
        raise ArchiveLimit("Download work deadline")


class _Output:
    """Clamp each prepared byte, including ZIP header rewrites and directory."""

    def __init__(self, file, cap, until):
        self.file, self.cap, self.until = file, cap, until

    def write(self, data):
        _time(self.until)
        if len(data) > self.cap - self.file.tell():
            raise ArchiveLimit("Download output size limit")
        n = self.file.write(data)
        if n != len(data):
            raise ArchiveUnavailable("Private download spool write failed")
        return n

    def tell(self):
        return self.file.tell()

    def seek(self, offset, whence=os.SEEK_SET):
        _time(self.until)
        offset = self.file.seek(offset, whence)
        if not 0 <= offset <= self.cap:
            raise ArchiveLimit("Download output size limit")
        return offset

    def flush(self):
        _time(self.until)
        self.file.flush()


def _snapshot(repo, branch, multiref, expected, until):
    try:
        _time(until)
        live = browse._branch_tip(repo, branch, multiref, until)
    except browse.BrowseMissing:
        return None
    if live is not None and live != expected:
        raise ArchiveConflict("Branch tip changed")
    return live


def _private(file, reserve):
    attrs = os.fstat(file.fileno())
    if (not stat.S_ISREG(attrs.st_mode) or attrs.st_uid != os.geteuid()
            or attrs.st_mode & 0o077 or attrs.st_nlink):
        raise ArchiveUnavailable("Private download spool is unavailable")
    if reserve:
        stats = os.fstatvfs(file.fileno())
        if stats.f_bavail * stats.f_frsize < graph.FREE_FLOOR_BYTES + reserve:
            raise ArchiveLimit("Insufficient temporary disk budget")
    return attrs


def _prepare(repo, slug, branch, expected_tip, multiref, deadline, cap, filename, fill):
    if (not forge_auth.good_slug(slug) or not refs.good_branch(branch)
            or type(multiref) is not bool or not multiref and branch != "main"):
        raise ValueError("Invalid Large Git download selection")
    graph._oid(expected_tip)
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise ValueError("Invalid Large Git download deadline")
    until = min(deadline, time.monotonic() + WORK_SECONDS)
    _time(until)

    file = None
    try:
        with graph._repo(repo, multiref=multiref) as state:
            tip = _snapshot(state, branch, multiref, expected_tip, until)
            if tip is None:
                raise browse.BrowseMissing("Branch has no commit")
            file = tempfile.TemporaryFile(mode="w+b", buffering=0)
            _private(file, cap)
            output = _Output(file, cap, until)
            fill(state, tip, output, until)
            output.flush()
            size = output.seek(0, os.SEEK_END)
            if _private(file, 0).st_size != size:
                raise ArchiveUnavailable("Private download spool size mismatch")
            output.seek(0)
            if _snapshot(state, branch, multiref, tip, until) != tip:
                raise ArchiveConflict("Branch tip changed")
            _time(until)
        result = SourceArchive(file, size, filename, tip)
        file = None
        return result
    except browse.BrowseMissing:
        raise FileNotFoundError("Selected committed branch or file not found") from None
    except ArchiveError:
        raise
    except zipfile.LargeZipFile:
        raise ArchiveLimit("ZIP size limit") from None
    except (ValueError, KeyError, OSError) as exc:
        _time(until)
        if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise ArchiveLimit("Insufficient temporary disk budget") from None
        raise ArchiveUnavailable("Large Git download could not be verified") from None
    finally:
        if file is not None:
            file.close()


def prepare_raw(repo, *, slug, branch, expected_tip, path, multiref, deadline):
    """Return exact bytes and original basename of a selected committed file."""
    parts = browse._check_path(path)
    if not parts:
        raise ValueError("A committed file path is required")

    def fill(state, tip, output, until):
        mode, oid = browse._walk(state, tip, parts, until)
        if mode == browse.TREE:
            raise browse.BrowseMissing("File not found")
        if mode not in _REGULAR:
            raise ArchiveUnsupported("Unsupported download entry type")

        def header(_kind, size):
            if size > RAW:
                raise ArchiveLimit("Raw download size limit")

        _, size = browse._stream_object(state, oid, b"blob", until, header=header, accept=output.write)
        if output.tell() != size:
            raise ArchiveUnavailable("Private raw output size mismatch")

    return _prepare(repo, slug, branch, expected_tip, multiref, deadline, RAW, parts[-1].decode("utf-8"), fill)


class _ZipTree:
    def __init__(self, repo, zip_file, until):
        self.repo, self.zip, self.until = repo, zip_file, until
        self.entries = self.files = self.content = 0

    def walk(self, tree, parent="", depth=0, ancestors=frozenset()):
        _time(self.until)
        if tree in ancestors:
            raise ArchiveUnsupported("Invalid tree ancestry")
        ancestors = ancestors | {tree}
        names = set()
        for raw, (mode, oid) in browse._tree(self.repo, tree, self.until).items():
            _time(self.until)
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                raise ArchiveLimit("Too many archive entries")
            name, key = _member_name(raw)
            if key in names:
                raise ArchiveUnsupported("Archive path collision")
            names.add(key)
            path = f"{parent}/{name}" if parent else name
            if depth >= MAX_DEPTH or len(path.encode("utf-8")) > MAX_PATH_BYTES:
                raise ArchiveLimit("Archive path budget")
            if mode == browse.TREE:
                self.zip.writestr(_entry(path, mode), b"")
                self.walk(oid, path, depth + 1, ancestors)
            elif mode in _REGULAR:
                self.files += 1
                if self.files > MAX_FILES:
                    raise ArchiveLimit("Too many archived files")
                self.member(path, mode, oid)
            else:
                raise ArchiveUnsupported("Unsupported archive entry type")

    def member(self, path, mode, oid):
        info = _entry(path, mode)
        with ExitStack() as entry:
            member = None

            def header(_kind, size):
                nonlocal member
                _time(self.until)
                # Additional path aliases are additional archive bytes, even
                # when Git stores the very same tree or blob only one time.
                if size > CONTENT - self.content:
                    raise ArchiveLimit("Source content too large")
                self.content += size
                info.file_size = size
                member = entry.enter_context(self.zip.open(info, mode="w"))

            def accept(chunk):
                _time(self.until)
                if member.write(chunk) != len(chunk):
                    raise ArchiveUnavailable("ZIP member write failed")

            browse._stream_object(self.repo, oid, b"blob", self.until, header=header, accept=accept)


def prepare_zip(repo, *, slug, branch, expected_tip, multiref, deadline):
    """Return one deterministic portable ZIP of exactly the pinned tree."""
    def fill(state, tip, output, until):
        tree, _, _ = browse._commit(state, tip, until)
        with zipfile.ZipFile(output, mode="w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
            _ZipTree(state, archive, until).walk(tree)

    # _prepare validates slug and OID before opening the repository/spool.
    if not forge_auth.good_slug(slug):
        raise ValueError("Invalid Large Git download selection")
    graph._oid(expected_tip)
    filename = f"{slug}-{expected_tip[:12]}.zip"
    return _prepare(repo, slug, branch, expected_tip, multiref, deadline, ARCHIVE, filename, fill)
