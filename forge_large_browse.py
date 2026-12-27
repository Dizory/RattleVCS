"""Read-only views of a selected committed ref of a Large Git repository.

The caller supplies an already authorized repository and holds its usual
repository guard. Only the current ref and native-decoded tree links select
objects. HTML-escape all returned strings; the backend renders no markup.
"""
from pathlib import Path
import math
import os
import re
import time
import unicodedata

import forge_git
import forge_large_graph as graph
import forge_large_objects as objects
import forge_refs as refs
from graph_links import commit_wire, tree_wire
from rv import safe_name

MAX_PREVIEW_BYTES = 16 * 1024
MAX_BLAME_LINES = forge_git.BLAME_MAX_LINES
MAX_ENTRIES = 256
MAX_COMMITS = 20
MAX_COMPONENT_BYTES = 255
MAX_PATH_BYTES = 4094
MAX_DEPTH = 64
READ_SECONDS = 12
TREE = b"40000"
_README = (b"README.md", b"README.txt", b"README")
_TEXT_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_NAME_CONTROL = frozenset(("Cc", "Cf", "Cs"))


class BrowseError(ValueError):
    """Invalid input or a repository outside the supported read subset."""


class BrowseStale(BrowseError):
    """The live main ref does not match the caller's displayed tip."""


class BrowseMissing(FileNotFoundError):
    """No requested file/directory exists at the selected committed tip."""


class _SkipReadme(Exception):
    """Stop optional preview before reading the rest of an oversized object."""


def _check_path(path):
    if not isinstance(path, tuple) or len(path) > MAX_DEPTH:
        raise BrowseError("Invalid Large Git path")
    total = max(0, len(path) - 1)
    result = []
    for segment in path:
        raw = _encode_name(segment)
        total += len(raw)
        if total > MAX_PATH_BYTES:
            raise BrowseError("Large Git path too long")
        result.append(raw)
    return tuple(result)


def _encode_name(name):
    if not isinstance(name, str) or not name or len(name) > MAX_COMPONENT_BYTES:
        raise BrowseError("Invalid Large Git path component")
    if any(unicodedata.category(char) in _NAME_CONTROL for char in name):
        raise BrowseError("Unsupported Large Git path encoding")
    try:
        raw = name.encode("utf-8")
        safe_name(raw)
    except (UnicodeError, ValueError):
        raise BrowseError("Invalid Large Git path component") from None
    if len(raw) > MAX_COMPONENT_BYTES:
        raise BrowseError("Large Git path component too long")
    return raw


def _display_name(raw):
    try:
        name = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        raise BrowseError("Unsupported Large Git path encoding") from None
    _encode_name(name)
    return name


def _deadline(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise BrowseError("Invalid browse deadline")
    bound = min(value, time.monotonic() + READ_SECONDS)
    _check_time(bound)
    return bound


def _check_time(until):
    if time.monotonic() >= until:
        raise BrowseError("Large Git browse deadline")


def _version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _stream_object(repo, oid, expected, until, *, header, accept):
    """Read a checked ref-selected loose object into a provisional sink."""
    _check_time(until)
    graph._oid(oid)
    prefix, name = oid[:2], oid[2:]

    def check_header(kind, size):
        if kind != expected:
            raise BrowseError("Object has an unexpected type")
        header(kind, size)

    with refs._dir(prefix, at=repo.objects, mount=repo.mount) as (fan, _):
        with refs._leaf(fan, name, repo.mount) as (_, info):
            # The only procfs link followed is this process's retained,
            # verified directory fd, never a path from the tree or query.
            anchored = Path("/proc/self/fd") / str(fan) / name
            kind, size = objects._read_loose(anchored, oid, header=check_header, accept=accept, deadline=until)
            after = os.stat(name, dir_fd=fan, follow_symlinks=False)
            if _version(after) != _version(info):
                raise BrowseError("Loose object changed while browsing")
    return kind, size


def _object(repo, oid, expected, until, *, small_only=False):
    """Collect only bounded metadata or a preview-sized verified blob."""
    body = None

    def header(kind, size):
        nonlocal body
        if small_only and size > MAX_PREVIEW_BYTES:
            raise _SkipReadme()
        if kind != b"blob" or size <= MAX_PREVIEW_BYTES:
            body = bytearray()

    def accept(chunk):
        if body is not None:
            body.extend(chunk)

    kind, size = _stream_object(repo, oid, expected, until, header=header, accept=accept)
    return kind, size, bytes(body) if body is not None else None


def _commit(repo, oid, until, *, native=None):
    _, _, body = _object(repo, oid, b"commit", until)
    decode = native or graph._native
    tree, parents, message = commit_wire(body, lambda op: decode(op, 345, until))
    return tree.hex(), tuple(oid.hex() for oid in parents), message


def _tree(repo, oid, until, *, native=None):
    _, _, body = _object(repo, oid, b"tree", until)
    result = {}
    previous = None
    decode = native or graph._native
    rows = tree_wire(body, lambda op: decode(op, objects.MAX_METADATA + 4, until),
                     limit=repo.limits.graph_links)
    for mode, name, value in rows:
        _check_time(until)
        safe_name(name)
        key = name + (b"/" if mode == TREE else b"")
        if name in result or (previous is not None and key <= previous):
            raise BrowseError("Invalid Large Git tree order")
        result[name] = (mode, value.hex())
        previous = key
    return result


def _history(repo, tip, until):
    rows, seen = [], set()
    oid = tip
    while oid is not None and len(rows) < MAX_COMMITS:
        if oid in seen:
            raise BrowseError("Invalid history cycle")
        seen.add(oid)
        _, parents, message = _commit(repo, oid, until)
        rows.append({"oid": oid, "subject": forge_git._subject(message)})
        oid = parents[0] if parents else None
    if oid in seen:
        raise BrowseError("Invalid history cycle")
    return rows, oid is not None


def _walk(repo, tip, parts, until):
    tree, _, _ = _commit(repo, tip, until)
    mode, oid = TREE, tree
    seen = set()
    for part in parts:
        if mode != TREE:
            raise BrowseMissing("Directory not found")
        if oid in seen:
            raise BrowseError("Invalid directory cycle")
        seen.add(oid)
        record = _tree(repo, oid, until).get(part)
        if record is None:
            raise BrowseMissing("File or directory not found")
        mode, oid = record
    if mode == TREE and oid in seen:
        raise BrowseError("Invalid directory cycle")
    return mode, oid


def _listing(members, until):
    rows, clipped = [], False
    for raw, (mode, _) in members.items():
        _check_time(until)
        # Refuse non-roundtrippable names, including beyond the rendering cap.
        # Never invent a browser path for an unaddressable name.
        name = _display_name(raw)
        if len(rows) < MAX_ENTRIES:
            rows.append({"name": name, "kind": "tree" if mode == TREE else "blob",
                         "mode": mode.decode("ascii")})
        else:
            clipped = True
    return rows, clipped


def _file(repo, oid, until, *, small_only=False):
    _, size, data = _object(repo, oid, b"blob", until, small_only=small_only)
    if size > MAX_PREVIEW_BYTES:
        return "large", size, None
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        return "binary", size, None
    if _TEXT_CONTROL.search(text):
        return "binary", size, None
    return "text", size, text


def _readme(repo, members, until):
    # Choose one conventional root filename, not arbitrary Markdown paths.
    for name in _README:
        item = members.get(name)
        if item is None or item[0] == TREE:
            continue
        try:
            kind, _, text = _file(repo, item[1], until, small_only=True)
        except (_SkipReadme, OSError, ValueError):
            return None
        return {"name": name.decode("ascii"), "kind": "text", "text": text} if kind == "text" else None
    return None


def _branch_tip(state, branch, multiref, until):
    if not multiref:
        return graph._tip(state)
    import forge_large_multi as multi
    snap = multi._snapshot(state, until)[0]
    if branch not in snap and (snap or branch != "main"):
        raise BrowseMissing("Branch not found")
    return snap.get(branch)


def _versions(repo, tip, parts, revision, until, *, base=None, blame=False):
    # Keep the optional host-native tools local to this read-only request.
    # Other callers of _commit and _tree include ref and tag publication.
    native = forge_git._browse_decoder(graph._native)

    def tree(oid):
        members = _tree(repo, oid, until, native=native)
        return ((mode, name, child) for name, (mode, child) in members.items())

    try:
        return forge_git._file_versions(tip, parts, revision, until,
                                        commit=lambda oid: _commit(repo, oid, until, native=native),
                                        tree=tree, preview=lambda oid: _file(repo, oid, until), base=base,
                                        **({"blame": True} if blame else {}))
    except FileNotFoundError:
        raise BrowseMissing("File version not found") from None


def valid_blame(rows, version):
    return forge_git.valid_blame(rows, version, max_bytes=MAX_PREVIEW_BYTES)


def view(repo, *, expected_tip=None, section="tree", path=(), deadline, branch="main", multiref=False,
         revision=None, base=None, blame=None):
    """Return a ref-selected tree, file, history or file versions view.

    Pass an exact lowercase tip to reject stale navigation or None to read the
    current view. File versions require a pinned tip and a file path; their
    optional revision must fall within that path's history window. A comparison
    base requires a revision and shares the same window. Line attribution
    also requires a revision and accepts a display start line. Call while
    holding the authorized per-repository guard.
    """
    if not isinstance(section, str) or section not in ("tree", "file", "history", "versions"):
        raise BrowseError("Invalid Large Git view")
    if not refs.good_branch(branch) or (not multiref and branch!="main"):
        raise BrowseError("Invalid Large Git branch")
    parts = _check_path(path)
    if (section in ("file", "versions") and not parts) or (section == "history" and parts):
        raise BrowseError("Path does not match the requested view")
    if section == "versions" and expected_tip is None:
        raise BrowseError("File versions require an expected tip")
    if base is not None and revision is None:
        raise BrowseError("A comparison base requires a file revision")
    if blame is not None and (section != "versions" or revision is None or base is not None
                              or type(blame) is not int or not 1 <= blame <= MAX_BLAME_LINES):
        raise BrowseError("Invalid file line history selection")
    if revision is not None:
        if section != "versions":
            raise BrowseError("Revision does not match the requested view")
        try:
            graph._oid(revision)
            if base is not None:
                graph._oid(base)
        except ValueError:
            raise BrowseError("Invalid file revision") from None
    if expected_tip is not None:
        try:
            graph._oid(expected_tip)
        except ValueError:
            raise BrowseError("Invalid expected main tip") from None
    until = _deadline(deadline)
    try:
        with graph._repo(repo, multiref=True) if multiref else graph._repo(repo) as state:
            tip = _branch_tip(state, branch, multiref, until)
            if expected_tip is not None and tip != expected_tip:
                raise BrowseStale("Main changed; refresh the view")
            answer = {"tip": tip, "section": section, "path": path, "entries": [], "commits": [],
                      "kind": None, "size": None, "text": None, "entries_truncated": False,
                      "commits_truncated": False, "readme": None}
            if tip is None:
                if parts:
                    raise BrowseMissing("Repository has no committed files")
            elif section == "history":
                answer["commits"], answer["commits_truncated"] = _history(state, tip, until)
            elif section == "versions":
                versions = _versions(state, tip, parts, revision, until, base=base, blame=blame is not None)
                if (not isinstance(versions, dict) or ("blame" in versions) != (blame is not None)
                        or "blame_start" in versions or not valid_blame(versions.get("blame"), versions.get("version"))):
                    raise BrowseError("Invalid file line history result")
                answer.update(versions)
                if blame is not None:
                    answer["blame_start"] = blame
            else:
                mode, oid = _walk(state, tip, parts, until)
                if section == "tree":
                    if mode != TREE:
                        raise BrowseMissing("Directory not found")
                    members = _tree(state, oid, until)
                    answer["entries"], answer["entries_truncated"] = _listing(members, until)
                    if not parts:
                        answer["readme"] = _readme(state, members, until)
                else:
                    if mode == TREE:
                        raise BrowseMissing("File not found")
                    answer["kind"], answer["size"], answer["text"] = _file(state, oid, until)
            _check_time(until)
            if _branch_tip(state, branch, multiref, until) != tip:
                raise BrowseStale("Main changed; refresh the view")
            return answer
    except (BrowseError, BrowseMissing):
        raise
    except (OSError, ValueError):
        raise BrowseError("Large Git view cannot be verified") from None
