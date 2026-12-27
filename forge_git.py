"""Private per-repository Smart HTTP and read-only Git object browser.

The outer forge owns authentication/authorization. Browser requests never
check out a working tree or run system Git. Network writes keep the v0.7
single-ref, fast-forward-only receive policy and native object validation.
"""
from array import array
from contextlib import nullcontext
from functools import partial
from pathlib import Path
import os
import re
import stat
import subprocess
import time

from graph_links import commit_wire, tree_wire
import forge_export
import forge_auth
import forge_branches
import forge_refs
import forge_tags
import receive_pack
import rv
import smart_http

APP = Path(__file__).resolve().parent
MAIN = "main"
MAX_PATH_BYTES = 4094
MAX_PATH_COMPONENTS = 64
MAX_COMMITS = 20
MAX_FILE_HISTORY_TREES = 256
MAX_FILE_HISTORY_ENTRIES = 16 * 1024
MAX_FILE_HISTORY_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_SUBJECT_BYTES = 256
MAX_TEXT = 128 * 1024
BLAME_MAX_BYTES = 1024 * 1024
BLAME_MAX_LINES = 4096
BLAME_MAX_COMPARISONS = 2_000_000
BLAME_RECHECK_SECONDS = .3
MAX_LISTING_BYTES = 256 * 1024
MAX_REF_FILES = (forge_refs.MAX_BRANCH_COMPONENTS + 2) * smart_http.MAX_BRANCHES
MAX_PACKED_REFS = 1024 * 1024
READ_SECONDS = 12
OBJECT_TYPES = {b"commit": b"C", b"tree": b"T", b"blob": b"B"}
DIRS = ("objects", "objects/info", "objects/pack", "refs", "refs/heads", "refs/tags")


def _slug(value):
    if not forge_auth.good_slug(value):
        raise ValueError("Invalid repository slug")
    return value


def _directory(path):
    # The service owns this tree; do not serve paths writable by other users.
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("Unsafe forge repository directory")
    return path


def _root(root):
    root = Path(root).absolute()
    _directory(root)
    if root.resolve(strict=True) != root:
        raise ValueError("Unsafe forge root")
    return root


def repo_path(root, slug):
    """Return the existing canonical repository directory; do not follow links."""
    name = _slug(slug) + ".git"
    base = _root(root)
    path = _directory(_directory(base / "repos") / name)
    forge_refs.check_repo(base, name)
    return path


def create(root, slug):
    """Reserve and initialize a new bare repo; never replace an existing path."""
    filename = _slug(slug) + ".git"
    parent = _root(root) / "repos"
    try:
        parent.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        receive_pack.fsync_dir(parent.parent)
    _directory(parent)
    path = parent / filename
    path.mkdir(mode=0o700)  # Atomic exclusive reservation, including dangling links.
    dirs, files = [path], []
    try:
        for name in DIRS:
            dest = path / name
            dest.mkdir(mode=0o700)
            dirs.append(dest)
        for name, value in (
            ("config", b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"),
            ("HEAD", b"ref: refs/heads/main\n"),
        ):
            target = path / name
            receive_pack.write_durable(target, value)
            files.append(target)
        for dest in reversed(dirs):
            receive_pack.fsync_dir(dest)
        receive_pack.fsync_dir(parent)
        return path
    except Exception:
        # Never recursively delete a path on error. If initialization was
        # interrupted or an unexpected file appeared, leave it to the operator.
        for dest in reversed(files):
            try:
                dest.unlink()
            except OSError:
                pass
        for dest in reversed(dirs):
            try:
                dest.rmdir()
            except OSError:
                pass
        raise


def _browse_tools():
    """Resolve the optional pair from the application image, never from a repo."""
    directory = APP / "browse-readers"
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return APP
    owners = (0, os.geteuid())
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022:
        raise ValueError("Invalid browser helper directory")
    for name in ("rv-core", "rv-pack"):
        path = directory / name
        try:
            info = path.lstat()
        except OSError:
            raise ValueError("Incomplete browser helper installation") from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022
                or not os.access(path, os.X_OK)):
            raise ValueError("Invalid browser helper")
    return directory


def _browse_decoder(fallback):
    tools = _browse_tools()
    if tools == APP:
        return fallback
    return partial(receive_pack.ReceivePack._native, None, tools / "rv-core", ())


def _receiver(path, *, browse=False):
    tools = _browse_tools() if browse else APP
    return receive_pack.ReceivePack(path, APP / "rv-indexpack", tools / "rv-pack",
                                    tools / "rv-core", branch=MAIN)


def _path_parts(path):
    if not isinstance(path, str) or len(path) > MAX_PATH_BYTES:
        raise ValueError("Invalid tree path")
    if not path:
        return ()
    raw = path.encode("utf-8")
    if len(raw) > MAX_PATH_BYTES:
        raise ValueError("Tree path is too long")
    parts = raw.split(b"/")
    if len(parts) > MAX_PATH_COMPONENTS:
        raise ValueError("Tree path is too deep")
    for item in parts:
        if len(item) > 255:
            raise ValueError("Tree path component is too long")
        rv.safe_name(item)
    return parts


def _oid(value):
    try:
        return smart_http.oid(value)
    except smart_http.ProtocolError as exc:
        raise ValueError("Invalid repository object ID") from exc


class _ReadRepository:
    """Bounded read view shared by the browser and the legacy UploadPack."""

    def __init__(self, path, *, deadline=None, browse=False):
        self.git = path
        self.reader = _receiver(path, browse=browse)
        self.deadline = time.monotonic() + READ_SECONDS
        if deadline is not None:self.deadline=min(self.deadline,deadline)
        self._packs = None
        self._recent_commit = None
        self.refs = self._refs()

    def _native(self, op, cap):
        return self.reader._native(self.reader.loose, (), op, cap, self.deadline)

    def _refs(self):
        rf = self.reader.refs
        raw = receive_pack.read_regular(self.git / "packed-refs", MAX_PACKED_REFS, missing=True)
        refs = {}
        if raw is not None:
            out = self._native(b"F" + raw, MAX_PACKED_REFS)
            for i, row in enumerate(out.splitlines()):
                if i >= smart_http.MAX_BRANCHES:
                    raise ValueError("Too many repository branches")
                value, sep, name = row.partition(b" ")
                key = name.decode("ascii")
                if not sep or "/" in key or not forge_refs.good_branch(key) or key in refs:
                    raise ValueError("Invalid packed ref")
                refs[key] = _oid(value)
        loose, namespaces = forge_refs.loose_branches(
            rf, ref_limit=smart_http.MAX_BRANCHES, entry_limit=MAX_REF_FILES, deadline=self.deadline,
        )
        refs.update(loose)
        if len(refs) > smart_http.MAX_BRANCHES:
            raise ValueError("Too many repository branches")
        if any(name in namespaces or forge_refs.name_conflict(name, refs) for name in refs):
            raise ValueError("Branch namespace conflicts with a ref")
        return refs

    def head(self):
        return MAIN, self.reader.tip, self.refs.get(MAIN)

    def read_ref(self, path):
        try:
            name = Path(path).relative_to(self.reader.refs).as_posix()
        except ValueError:
            raise ValueError("Invalid branch") from None
        if not forge_refs.good_branch(name):
            raise ValueError("Invalid branch")
        return self.refs.get(name)

    def get(self, oid):
        value = _oid(oid.encode("ascii"))
        if self._recent_commit is not None and value == self._recent_commit[0]:
            return b"C", self._recent_commit[1]
        if self._packs is None:
            self._packs, _ = self.reader._known_packs(self.deadline)
        tag, body = self.reader._object(value.encode("ascii"), self._packs, self.deadline)
        if tag == b"commit":
            self._recent_commit = value, body
        return OBJECT_TYPES[tag], body

    def get_commit(self, oid):
        tag, body = self.get(oid)
        if tag != b"C":
            raise ValueError("Ref does not point to a commit")
        tree, parents, message = commit_wire(body, lambda op: self._native(op, 345))
        return tree.hex(), tuple(p.hex() for p in parents), message

    def parse_tree(self, body):
        for mode, name, oid in tree_wire(body, lambda op: self._native(op, receive_pack.MAX_OBJECT + 4),
                                          limit=receive_pack.MAX_OBJECTS):
            yield mode, name, oid.hex()

    def tree(self, oid):
        tag, body = self.get(oid)
        if tag != b"T":
            raise ValueError("Expected tree object")
        return self.parse_tree(body)


def _subject(message):
    prefix = message[:MAX_SUBJECT_BYTES]
    first = prefix.split(b"\n", 1)[0].decode("utf-8", errors="replace")
    safe = "".join(ch if ch.isprintable() or ch == "\t" else "\ufffd" for ch in first)
    return safe + ("\u2026" if len(message) > MAX_SUBJECT_BYTES and b"\n" not in prefix else "")


def snapshot(root, slug, branch="", path="", *, expected_tip=None):
    """Read current branch tip, bounded first-parent history and one tree/blob.

    Empty `branch` means the default branch. Empty `path` means root.
    An unborn default branch is a valid, empty repository view.
    """
    parts = _path_parts(path)
    if not isinstance(branch, str) or (branch and not forge_refs.good_branch(branch)):
        raise ValueError("Invalid branch")
    repo = _ReadRepository(repo_path(root, slug), browse=True)
    branch = branch or MAIN
    tip = repo.refs.get(branch)
    if expected_tip is not None and tip != expected_tip:
        from forge_repo_search import SearchStale
        raise SearchStale("branch tip changed")
    data = dict(branches=sorted(repo.refs), branch=branch, commits=[], entries=[], path=path,
                kind="tree", text=None, binary=False, preview_limited=False, entries_omitted=False)
    if tip is None:
        if branch != MAIN or parts:
            raise FileNotFoundError("Branch or path unavailable")
        return data

    tree, parents, message = repo.get_commit(tip)
    data["commits"].append({"oid": tip, "subject": _subject(message)})
    seen = {tip}
    while parents and len(data["commits"]) < MAX_COMMITS:
        oid = parents[0]
        if oid in seen:
            raise ValueError("Unexpected history cycle")
        seen.add(oid)
        _, parents, message = repo.get_commit(oid)
        data["commits"].append({"oid": oid, "subject": _subject(message)})

    oid, kind = tree, b"T"
    for part in parts:
        if kind != b"T":
            raise FileNotFoundError("Tree path unavailable")
        for mode, name, target in repo.tree(oid):
            if name == part:
                oid, kind = target, b"T" if mode == b"40000" else b"B"
                break
        else:
            raise FileNotFoundError("Tree path unavailable")

    if kind == b"T":
        remaining = MAX_LISTING_BYTES
        for mode, name, _ in repo.tree(oid):
            try:
                label = name.decode("utf-8")
            except UnicodeDecodeError:
                # The Git protocol still handles valid non-UTF8 paths, but
                # this UTF-8 web interface cannot safely round-trip them.
                data["entries_omitted"] = True
                continue
            child = f"{path}/{label}" if path else label
            size = len(child.encode("utf-8"))
            if len(parts) >= MAX_PATH_COMPONENTS or size > MAX_PATH_BYTES:
                data["entries_omitted"] = True
                continue
            if size > remaining:
                data["entries_omitted"] = True
                break
            remaining -= size
            kind_label = "tree" if mode == b"40000" else "blob"
            data["entries"].append({"name": label, "kind": kind_label, "path": child})
        return data

    kind, _, text = _preview_blob(repo, oid)
    data.update(kind="blob", preview_limited=kind == "large", binary=kind == "binary", text=text)
    return data


def _preview_blob(repo, oid):
    tag, body = repo.get(oid)
    if tag != b"B":
        raise ValueError("Expected blob object")
    size = len(body)
    if size > MAX_TEXT:
        return "large", size, None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "binary", size, None
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        return "binary", size, None
    return "text", size, text


def _file_version_oid(value):
    if not isinstance(value, str):
        raise ValueError("Invalid file history object ID")
    return _oid(value.encode("ascii"))


def valid_blame(rows, version, *, max_bytes):
    if rows is None:
        return True
    if not isinstance(rows, list) or len(rows) > BLAME_MAX_LINES:
        return False
    if not isinstance(version, dict) or version.get("kind") != "text":
        return False
    text = version.get("text")
    if not isinstance(text, str) or len(text) > max_bytes:
        return False
    try:
        if len(text.encode("utf-8")) > max_bytes:
            return False
    except UnicodeError:
        return False
    line_count = text.count("\n") + int(bool(text) and not text.endswith("\n"))
    if len(rows) != line_count:
        return False
    for row in rows:
        if row is None:
            continue
        if (not isinstance(row, dict) or set(row) != {"oid", "line"}
                or type(row["line"]) is not int or not 1 <= row["line"] <= BLAME_MAX_LINES):
            return False
        try:
            _file_version_oid(row["oid"])
        except ValueError:
            return False
    return True


class _BlameLimit(Exception):
    """Optional attribution exceeded its work budget."""


def _blame_middle(left, right, charge):
    """Match the native line_diff.rs Myers tie-break, with compact bounded rows."""
    if not left or not right:
        return
    charge(len(left) + len(right))
    ids = {line: i for i, line in enumerate(left)}
    a = [ids[line] for line in left]
    b = [ids.get(line, -1) for line in right]
    if all(v < 0 for v in b):
        return

    # After d edits, row[k] is the furthest x after k deletions. The shared
    # prefix was consumed already. A coordinate never exceeds 3 * 4096.
    trace = [array("H", [0])]
    for d in range(1, len(a) + len(b) + 1):
        previous = trace[-1]
        row = array("H")
        charge(d + 1)
        for k in range(d + 1):
            delete = k > 0 and (k == d or previous[k - 1] >= previous[k])
            i = previous[k - delete] + delete
            j = i + d - 2 * k
            start = i
            while i < len(a) and j < len(b) and a[i] == b[j]:
                i += 1
                j += 1
            if i != start:
                charge(i - start)
            if i == len(a) and j == len(b):
                # Walk the edit path backwards. Only equal runs have parents.
                for step, prev in reversed(list(enumerate(trace, 1))):
                    delete = k > 0 and (k == step or prev[k - 1] >= prev[k])
                    old = prev[k - delete]
                    while i > old + delete:
                        i -= 1
                        yield i, i + step - 2 * k
                    k -= delete
                    i = old
                return
            row.append(i)
        trace.append(row)
    raise _BlameLimit()


def _blame_parents(before, after, charge):
    """Map new line indices to the indices of retained lines in the parent."""
    overlap = min(len(before), len(after))
    prefix, suffix = 0, 0
    while prefix < overlap:
        charge(1)
        if before[prefix] != after[prefix]:
            break
        prefix += 1
    while suffix < overlap - prefix:
        charge(1)
        if before[-1 - suffix] != after[-1 - suffix]:
            break
        suffix += 1

    parent = list(range(prefix)) + [None] * (len(after) - prefix - suffix)
    parent.extend(range(len(before) - suffix, len(before)))
    a = before[prefix:len(before) - suffix]
    b = after[prefix:len(after) - suffix]
    for i, j in _blame_middle(a, b, charge):
        parent[prefix + j] = prefix + i
    return parent


def _file_line_blame(chain, read_preview, known_start, until):
    """Carry matching LF lines through the provable first-parent text segment."""
    from forge_repo_search import _lfs

    # Leave room for the mandatory final deadline and ref checks.
    deadline = until - BLAME_RECHECK_SECONDS
    remaining = BLAME_MAX_COMPARISONS
    bytes_used = 0
    cache = {}

    def charge(comparisons):
        nonlocal remaining
        remaining -= comparisons
        if remaining < 0 or time.monotonic() >= deadline:
            raise _BlameLimit()

    def file_lines(blob):
        nonlocal bytes_used
        if blob not in cache:
            charge(0)
            kind, size, text = read_preview(blob)
            charge(0)
            bytes_used += size
            if (kind != "text" or size > MAX_TEXT or bytes_used > BLAME_MAX_BYTES
                    or re.search(r"\r(?!\n)", text)):
                raise _BlameLimit()
            if text.startswith("version https://git-lfs.github.com/spec/v1") and _lfs(text.encode("utf-8")):
                raise _BlameLimit()
            if text.count("\n") + bool(text and not text.endswith("\n")) > BLAME_MAX_LINES:
                raise _BlameLimit()
            parts = text.split("\n")
            lines = [line + "\n" for line in parts[:-1]]
            if parts[-1]:
                lines.append(parts[-1])
            cache[blob] = lines
        return cache[blob]

    try:
        # Keep the requested row fixed, and trace its index back through
        # parent snapshots. Stop as soon as every line has a known origin.
        oid, blob = next(chain)
        after = file_lines(blob)
        assigned = [None] * len(after)
        pending = [(row, row) for row in range(len(after))]
        for parent_oid, parent_blob in chain:
            if not pending:
                break
            if parent_blob is None:
                known_start = True
                break
            if parent_blob != blob:
                before = file_lines(parent_blob)
                parents = _blame_parents(before, after, charge)
                retained = []
                for row, index in pending:
                    if parents[index] is None:
                        assigned[row] = dict(oid=oid, line=index + 1)
                    else:
                        retained.append((row, parents[index]))
                pending = retained
                after = before
            oid, blob = parent_oid, parent_blob
        if known_start:
            for row, index in pending:
                assigned[row] = dict(oid=oid, line=index + 1)
        charge(0)
        return assigned
    except _BlameLimit:
        return None


def _file_versions(tip, parts, revision, until, *, commit, tree, preview, base=None, blame=False):
    """Project a literal file's history and requested snapshots from one pinned branch."""
    _file_version_oid(tip)
    if type(blame) is not bool or (blame and (revision is None or base is not None)):
        raise ValueError("Line history requires one file revision")
    if base is not None and revision is None:
        raise ValueError("File comparison requires a revision")
    requested = [(key, _file_version_oid(value))
                 for key, value in (("base", base), ("version", revision)) if value is not None]
    if not isinstance(parts, (tuple, list)) or not 1 <= len(parts) <= MAX_PATH_COMPONENTS:
        raise ValueError("Invalid file history path")
    for part in parts:
        if not isinstance(part, bytes) or len(part) > 255:
            raise ValueError("Invalid file history path")
        rv.safe_name(part)
    if sum(map(len, parts)) + len(parts) - 1 > MAX_PATH_BYTES:
        raise ValueError("File history path is too long")

    def clock():
        if not time.monotonic() < until:
            raise ValueError("File history deadline exceeded")

    message_bytes = 0

    def metadata(oid):
        nonlocal message_bytes
        clock()
        try:
            root, parents, message = commit(oid)
        except OSError:
            raise ValueError("File history commit unavailable") from None
        clock()
        message_bytes += len(message)
        if message_bytes > MAX_FILE_HISTORY_MESSAGE_BYTES:
            raise ValueError("File history message budget exceeded")
        parent = _file_version_oid(parents[0]) if parents else None
        return _file_version_oid(root), parent, _subject(message)

    rows, indices = [], {}
    current = tip
    while current is not None and len(rows) < MAX_COMMITS:
        if current in indices:
            raise ValueError("Unexpected file history cycle")
        indices[current] = len(rows)
        root, parent, subject = metadata(current)
        rows.append((current, root, subject))
        current = parent
    if current in indices:
        raise ValueError("Unexpected file history cycle")
    if any(oid not in indices for _, oid in requested):
        raise FileNotFoundError("File revision is outside the available history")

    tree_reads = tree_entries = 0
    cached = {}

    def file_at(root):
        nonlocal tree_reads, tree_entries
        visited, ancestors = [], set()
        result = None
        oid = root
        for depth, part in enumerate(parts):
            clock()
            if oid in ancestors:
                raise ValueError("Unexpected file history directory cycle")
            key = depth, oid
            if key in cached:
                result = cached[key]
                break
            if tree_reads >= MAX_FILE_HISTORY_TREES:
                raise ValueError("File history tree budget exceeded")
            tree_reads += 1
            visited.append(key)
            ancestors.add(oid)
            record = None
            try:
                for mode, name, target in tree(oid):
                    clock()
                    tree_entries += 1
                    if tree_entries > MAX_FILE_HISTORY_ENTRIES:
                        raise ValueError("File history tree entry budget exceeded")
                    if name == part:
                        if record is not None or mode not in (b"40000", b"100644", b"100755"):
                            raise ValueError("Invalid file history tree entry")
                        record = mode, _file_version_oid(target)
            except OSError:
                raise ValueError("File history tree unavailable") from None
            if record is None:
                break
            mode, oid = record
            if depth == len(parts) - 1:
                if mode != b"40000":
                    result = mode.decode("ascii"), oid
                break
            if mode != b"40000":
                break
        for key in visited:
            cached[key] = result
        return result

    # Look one parent beyond the window to classify the oldest visible row.
    # This parent never qualifies as a requested revision.
    before_window = file_at(metadata(current)[0]) if current is not None else None
    versions = [file_at(root) for _, root, _ in rows]
    changes = [
        dict(oid=oid, subject=subject, before=before[0] if before else None, after=after[0] if after else None)
        for (oid, _, subject), before, after in zip(rows, versions[1:] + [before_window], versions)
        if before != after
    ]
    at_tip = versions[0] is not None
    if not at_tip and not changes:
        raise FileNotFoundError("File does not occur in the available history")

    # Resolve both tree entries before asking either object reader for content.
    selected = []
    for key, requested_oid in requested:
        entry = versions[indices[requested_oid]]
        if entry is None:
            raise FileNotFoundError("File does not exist in the requested revision")
        mode, blob = entry
        selected.append((key, requested_oid, mode, blob))

    answer = dict(tip=tip, changes=changes, limited=current is not None, at_tip=at_tip, version=None)
    previews = {}

    def read_preview(blob):
        clock()
        if blob not in previews:
            try:
                kind, size, text = preview(blob)
            except OSError:
                raise ValueError("File history preview unavailable") from None
            if (kind not in ("text", "binary", "large") or type(size) is not int or size < 0
                    or (not isinstance(text, str) if kind == "text" else text is not None)):
                raise ValueError("Invalid file history preview")
            previews[blob] = kind, size, text
        return previews[blob]

    for key, requested_oid, mode, blob in selected:
        kind, size, text = read_preview(blob)
        answer[key] = dict(oid=requested_oid, mode=mode, kind=kind, size=size, text=text)
    if blame:
        start = indices[revision]
        chain = ((oid, entry[1] if entry else None)
                 for (oid, _, _), entry in zip(rows[start:], versions[start:]))
        answer["blame"] = ([] if answer["version"]["text"] == ""
                           else _file_line_blame(chain, read_preview, before_window is None, until))
    clock()
    return answer


def file_versions(root, slug, branch, path, *, expected_tip, revision=None, base=None, blame=False):
    """Read pinned file history under the caller's authorized repo guard."""
    from forge_repo_search import SearchStale

    parts = _path_parts(path)
    if not parts or not isinstance(branch, str) or (branch and not forge_refs.good_branch(branch)):
        raise ValueError("Invalid file history selection")
    tip = _file_version_oid(expected_tip)
    branch = branch or MAIN
    repo = _ReadRepository(repo_path(root, slug), browse=True)

    def verify(refs):
        if refs.get(branch) != tip:
            raise SearchStale("branch tip changed")

    verify(repo.refs)
    try:
        answer = _file_versions(
            tip, parts, revision, repo.deadline, commit=repo.get_commit, tree=repo.tree,
            preview=lambda oid: _preview_blob(repo, oid), base=base, blame=blame,
        )
    except FileNotFoundError:
        verify(repo._refs())
        raise
    verify(repo._refs())
    return answer


def from_branch(root, slug, new, source):
    """Create a named branch while the caller holds the authorized repo guard."""
    if not forge_branches.good_branch(new) or not forge_branches.good_branch(source):
        raise ValueError("Invalid branch")
    repo = _ReadRepository(repo_path(root, slug))
    if len(forge_tags.snapshot(repo))+len(repo.refs)>=smart_http.MAX_BRANCHES:raise ValueError("Ref budget")
    return forge_branches.create_from(repo.reader, repo.refs, new, source)


TEXT_MIME = "text/plain; charset=utf-8"


def _git_response(root, slug, service, *, request, version_one, enable_named_branches=False):
    """Compute one response without accessing the client socket."""
    try:
        path = repo_path(root, slug)
    except (FileNotFoundError, ValueError):
        return 404, b"Repository unavailable\n", TEXT_MIME
    except OSError:
        return 503, b"Repository unavailable\n", TEXT_MIME

    mime = "application/x-" + service
    try:
        if service == smart_http.UPLOAD:
            repo = _ReadRepository(path)
            extra = {"pack_service": forge_export.export} if enable_named_branches else {}
            backend = forge_tags.TaggedUploadPack(tuple(repo.refs), factory=lambda: repo,tags=forge_tags.snapshot(repo) if enable_named_branches else {},
                                            branch_validator=forge_refs.good_branch, **extra)
            if request is None:
                rows = backend.advertise(version_one)
            else:
                return 200, backend.upload(request), mime + "-result"
        else:
            repo = _ReadRepository(path) if enable_named_branches else None
            backend = repo.reader if repo is not None else _receiver(path)
            tagmap=forge_tags.snapshot(repo) if repo is not None else {}
            if request is None:
                rows = (forge_tags.refs_for_receive(repo.refs,tagmap) if repo is not None
                        else backend.advertise())
            else:
                try:
                    if repo is not None:
                        _,_,wire,_=receive_pack.split_request(request,view_payload=True,ref_validator=lambda p:forge_refs.good_wire_branch(p) or forge_tags.good_wire(p))
                        if wire.startswith(forge_tags.PREFIX):
                            return 200,forge_tags.receive(repo,request,tagmap),mime+"-result"
                        if wire.decode("ascii")[11:] not in repo.refs and len(repo.refs)+len(tagmap)>=smart_http.MAX_BRANCHES:
                            return 200,receive_pack.report(wire,b"ref limit"),mime+"-result"
                    result = (forge_branches.receive(backend, repo.refs, request)
                              if repo is not None else backend.receive(request))
                    return 200, result, mime + "-result"
                except receive_pack.ReceiveError as exc:
                    raise smart_http.ProtocolError("Invalid receive request") from exc
    except smart_http.ProtocolError:
        if request is None:
            return 503, b"Repository unavailable\n", TEXT_MIME
        return 200, smart_http.pkt(b"ERR invalid Git request\n"), mime + "-result"
    except (ValueError, OSError, subprocess.SubprocessError):
        if request is None:
            return 503, b"Repository unavailable\n", TEXT_MIME
        return 200, smart_http.pkt(b"ERR repository unavailable\n"), mime + "-result"

    prefix = smart_http.pkt(("# service=" + service + "\n").encode("ascii"))
    return 200, (prefix, smart_http.FLUSH, rows), mime + "-advertisement"


def serve_git(handler, root, slug, tail, guard=None, *, enable_named_branches=False,allow_stream_chunked=False):
    """Serve an authorized request with no client socket I/O in `guard()`.

    The caller performs initial authorization. The optional guard may
    serialize storage and recheck live authorization immediately before it.
    Guard exceptions propagate to the outer HTTP handler.
    """
    method = handler.command
    services = (smart_http.UPLOAD, smart_http.RECEIVE)
    service = next((name for name in services if
                    (method == "GET" and tail == "/info/refs?service=" + name) or
                    (method == "POST" and tail == "/" + name)), None)
    if service is None:
        handler.reply(404, b"Endpoint unavailable\n")
        return

    request = None
    if method == "POST":
        if handler.headers.get_all("Content-Type", []) != ["application/x-" + service + "-request"]:
            handler.reply(415, b"Unsupported content type\n")
            return
        limit = smart_http.MAX_UPLOAD_REQUEST if service == smart_http.UPLOAD else receive_pack.MAX_REQUEST
        try:
            if allow_stream_chunked and service==smart_http.RECEIVE and handler.headers.get_all("Transfer-Encoding",[]):
                import tempfile
                from forge_large_http import copy_request
                with tempfile.TemporaryFile(mode="w+b") as incoming:
                    size=copy_request(handler,incoming,limit,time.monotonic()+smart_http.READ_DEADLINE)
                    if not 0<size<=limit:raise smart_http.ProtocolError("Invalid request")
                    incoming.seek(0);request=bytearray(size)
                    if incoming.readinto(request)!=size:raise smart_http.ProtocolError("Short spool")
            else:
                if allow_stream_chunked and handler.headers.get_all("Expect",[]):
                    lengths=handler.headers.get_all("Content-Length",[])
                    if (len(lengths)!=1 or not re.fullmatch(r"[0-9]{1,9}",lengths[0]) or not 0<int(lengths[0])<=limit
                            or [h.lower() for h in handler.headers.get_all("Expect",[])]!=["100-continue"]
                            or handler.headers.get_all("Transfer-Encoding",[])):
                        return handler.reply(417,b"Expectation not supported")
                    handler.send_response_only(100);handler.end_headers()
                request = smart_http.Handler.request_body(handler,limit,mutable=(enable_named_branches and service==smart_http.RECEIVE))
        except (smart_http.ProtocolError, OSError,ValueError):
            handler.reply(400, b"Invalid request\n")
            return

    version_one = handler.headers.get("Git-Protocol", "") == "version=1"
    with guard() if guard is not None else nullcontext():
        response = _git_response(root, slug, service, request=request, version_one=version_one,
                                 enable_named_branches=enable_named_branches)
    try:
        handler.reply(*response)
    finally:
        if isinstance(response[1], tuple):
            for chunk in response[1]:
                forge_export.release(chunk)
