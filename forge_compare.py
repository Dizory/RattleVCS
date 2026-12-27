"""Bounded compare and fast-forward publication for authorized Forge callers.

Call under the existing per-repository guard. Only validated branch names are
accepted; user-supplied commit IDs are comparison witnesses, never read roots.
"""
from contextlib import nullcontext
from difflib import SequenceMatcher, unified_diff
from heapq import heapify, heappop, heappush
import os
import re
import stat

import forge_branches as branches
import forge_git as git
import forge_refs
import receive_pack as legacy

MAX_HISTORY = legacy.MAX_OBJECTS
MAX_COMMIT_LIST = 20
MAX_CHANGES = 256
MAX_CHANGE_BYTES = 128 * 1024
MAX_DIFF_STEPS = 8192
MAX_PATCH_FILES = 8
MAX_PATCH_BLOB = 32 * 1024
MAX_PATCH_LINES = 400
MAX_PATCH_FILE_BYTES = 24 * 1024
MAX_PATCH_BYTES = 80 * 1024
MAX_README_BYTES = 64 * 1024
README_NAMES = (b"README.md", b"README.markdown", b"README.rst", b"README.txt", b"README")
TEXT_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
DIR = b"40000"
OID = re.compile(r"[0-9a-f]{40}\Z")


class Conflict(ValueError):
    """The preview is stale or this operation cannot fast-forward."""


class PublicationUncertain(OSError):
    """Ref rename occurred, but final directory durability was not verified."""


def _check_branch(value):
    if not branches.good_branch(value):
        raise ValueError("Invalid branch name")
    return value


def _check_oid(value):
    if not isinstance(value, str) or not OID.fullmatch(value) or value == "0" * 40:
        raise ValueError("Invalid expected revision")
    return value


def _read_pair(root, slug, source, target):
    _check_branch(source)
    _check_branch(target)
    repo = git._ReadRepository(git.repo_path(root, slug))
    try:
        return repo, repo.refs[source], repo.refs[target]
    except KeyError:
        raise FileNotFoundError("Branch not found") from None


def _history(repo, root, cache):
    pending, reached = [root], set()
    while pending:
        oid = pending.pop()
        if oid in reached:
            continue
        if oid not in cache:
            if len(cache) >= MAX_HISTORY:
                raise ValueError("Comparison history exceeds its work budget")
            tree, parents, message = repo.get_commit(oid)
            cache[oid] = tree, parents, git._subject(message)
        reached.add(oid)
        parents = cache[oid][1]
        if len(pending) + len(parents) > MAX_HISTORY * 2:
            raise ValueError("Comparison history exceeds its link budget")
        pending.extend(parents)
    return reached


def _commits(unique, cache):
    """Tip-first topological order; break parallel ties by object ID."""
    children = dict.fromkeys(unique, 0)
    for oid in unique:
        for parent in cache[oid][1]:
            if parent in unique:
                children[parent] += 1
    ready = [oid for oid, count in children.items() if not count]
    heapify(ready)
    rows = []
    while ready and len(rows) < MAX_COMMIT_LIST:
        oid = heappop(ready)
        _, parents, subject = cache[oid]
        rows.append({"oid": oid, "subject": subject})
        for parent in parents:
            if parent in unique:
                children[parent] -= 1
                if children[parent] == 0:
                    heappush(ready, parent)
    return rows


class _Diff:
    """Track only changed path names and modes/OIDs; never read blob contents."""
    def __init__(self, repo):
        self.repo = repo
        self.rows = []
        self.pairs = []
        self.remaining = MAX_CHANGE_BYTES
        self.steps = MAX_DIFF_STEPS
        self.stopped = False
        self.truncated = False

    def _emit(self, label, size, status, prev, next_):
        if len(self.rows) >= MAX_CHANGES or size > self.remaining:
            self.stopped = self.truncated = True
            return
        self.remaining -= size
        self.rows.append({"path": label, "status": status})
        self.pairs.append((prev, next_))

    def _tree(self, oid):
        return {name: (mode, child) for mode, name, child in self.repo.tree(oid)} if oid else {}

    def walk(self, old, new, prefix=b"", depth=0):
        if old == new or self.stopped:
            return
        if depth >= git.MAX_PATH_COMPONENTS:
            self.truncated = True
            return
        left, right = self._tree(old), self._tree(new)
        for name in sorted(left.keys() | right.keys()):
            if self.stopped or self.steps <= 0:
                self.stopped = self.truncated = True
                return
            self.steps -= 1
            prev, next_ = left.get(name), right.get(name)
            if prev == next_:
                continue
            path = prefix + b"/" + name if prefix else name
            if len(path) > git.MAX_PATH_BYTES:
                self.truncated = True
                continue
            try:
                label = path.decode("utf-8")
            except UnicodeDecodeError:
                # Match the browser's round-trip subset. Never invent a
                # label that could be mistaken for another actual path.
                self.truncated = True
                continue
            prev_dir = prev is not None and prev[0] == DIR
            next_dir = next_ is not None and next_[0] == DIR
            if prev_dir or next_dir:
                if prev is not None and not prev_dir:
                    self._emit(label, len(path), "D", prev, None)
                self.walk(prev[1] if prev_dir else None, next_[1] if next_dir else None,
                          path, depth + 1)
                if self.stopped:
                    return
                if next_ is not None and not next_dir:
                    self._emit(label, len(path), "A", None, next_)
            else:
                status = "A" if prev is None else "D" if next_ is None else "M"
                self._emit(label, len(path), status, prev, next_)


def _blob_text(repo, oid, limit):
    """Read only a blob proven by a native-parsed branch tree, never input OIDs."""
    if oid is None:
        return "text", ""
    tag, body = repo.get(oid)
    if tag != b"B":
        raise ValueError("Expected blob object")
    if len(body) > limit:
        return "too-large", None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "binary", None
    if TEXT_CONTROL.search(text):
        return "binary", None
    return "text", text


def _patch_path(prefix, path):
    raw = prefix + b"/" + path.encode("utf-8")
    if all(33 <= c < 127 and c not in (34, 92) for c in raw):
        return raw.decode("ascii")
    # Standard Git C-quoted patch path, byte-preserving for non-ASCII names.
    parts = ['"']
    for c in raw:
        if c in (34, 92):
            parts.append("\\" + chr(c))
        elif 32 <= c < 127:
            parts.append(chr(c))
        else:
            parts.append(f"\\{c:03o}")
    return "".join(parts) + '"'


def _lines(text):
    """Split only at LF, keeping CR as content and recording missing final LF."""
    parts = text.split("\n")
    return [part + "\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def version_hunks(before, after):
    """Compare two authorized previews in memory. None means no complete preview."""
    def span(start, count):
        if not count:
            return f"{start},0"
        return str(start + 1) if count == 1 else f"{start + 1},{count}"

    if any(len(s.encode("utf-8")) > 128 * 1024 or s.count("\n") > 4096 for s in (before, after)):
        return None
    old, new = _lines(before), _lines(after)
    if max(len(old), len(new)) > 4096:
        return None
    # Keep three context lines around a shared prefix and suffix. This also
    # bounds work for a small edit in a file full of repeated lines.
    start, end = 0, min(len(old), len(new))
    while start < end and old[start] == new[start]:
        start += 1
    tail = 0
    while tail < end - start and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    start, tail = max(0, start - 3), max(0, tail - 3)
    old = old[start:len(old) - tail]
    new = new[start:len(new) - tail]
    if len(old) * len(new) > 2_000_000:
        return None
    result, remaining = [], 1800
    matcher = SequenceMatcher(None, old, new, autojunk=False)
    for group in matcher.get_grouped_opcodes(3):
        a, b = group[0][1], group[0][3]
        left = span(start + a, group[-1][2] - a)
        right = span(start + b, group[-1][4] - b)
        rows = []
        for op, i, stop, j, last in group:
            if op == "equal":
                rows.extend((" ", start + k + 1, start + j + k - i + 1, old[k]) for k in range(i, stop))
            else:
                rows.extend(("-", start + k + 1, None, old[k]) for k in range(i, stop))
                rows.extend(("+", None, start + k + 1, new[k]) for k in range(j, last))
        remaining -= len(rows)
        if remaining < 0:
            return None
        result.append((f"@@ -{left} +{right} @@", rows))
    return result


def _patch(repo, path, prev, next_, limit):
    before_path, after_path = _patch_path(b"a", path), _patch_path(b"b", path)
    pieces = [f"diff --git {before_path} {after_path}\n"]
    oldmode, oldoid = prev if prev else (None, None)
    newmode, newoid = next_ if next_ else (None, None)
    if oldmode is None:
        pieces.append(f"new file mode {newmode.decode('ascii')}\n")
    elif newmode is None:
        pieces.append(f"deleted file mode {oldmode.decode('ascii')}\n")
    elif oldmode != newmode:
        pieces.append(f"old mode {oldmode.decode('ascii')}\nnew mode {newmode.decode('ascii')}\n")
    used = sum(len(piece.encode("utf-8")) for piece in pieces)
    if used > limit:
        return "too-large", None
    if oldoid == newoid:
        return "mode-only", "".join(pieces)
    oldkind, oldtext = _blob_text(repo, oldoid, MAX_PATCH_BLOB)
    if oldkind != "text":
        return oldkind, None
    if oldtext.count("\n") + bool(oldtext and not oldtext.endswith("\n")) > MAX_PATCH_LINES:
        return "too-large", None
    newkind, newtext = _blob_text(repo, newoid, MAX_PATCH_BLOB)
    if newkind != "text":
        return newkind, None
    if newtext.count("\n") + bool(newtext and not newtext.endswith("\n")) > MAX_PATCH_LINES:
        return "too-large", None
    for line in unified_diff(_lines(oldtext), _lines(newtext),
                             fromfile=before_path if prev else "/dev/null",
                             tofile=after_path if next_ else "/dev/null", n=3):
        part = line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
        used += len(part.encode("utf-8"))
        if used > limit:
            # Never present a broken unified patch or imply a partial hunk
            # is the full change. The file-status row remains accurate.
            return "too-large", None
        pieces.append(part)
    return "text", "".join(pieces)


def _patches(repo, file_diff):
    remaining, clipped = MAX_PATCH_BYTES, file_diff.truncated
    for i, (row, (prev, next_)) in enumerate(zip(file_diff.rows, file_diff.pairs)):
        if i >= MAX_PATCH_FILES or remaining <= 0:
            row.update(diff_kind="not-previewed", diff=None)
            clipped = True
            continue
        kind, patch = _patch(repo, row["path"], prev, next_, MAX_PATCH_FILE_BYTES)
        if patch is not None:
            size = len(patch.encode("utf-8"))
            if size > remaining:
                kind, patch = "not-previewed", None
            else:
                remaining -= size
        row.update(diff_kind=kind, diff=patch)
        if kind in ("too-large", "not-previewed"):
            clipped = True
    return clipped


def branch_readme(root, slug, branch=""):
    """Read one conventional root README as safe-to-escape plain UTF-8 only."""
    picked = _check_branch(branch) if branch != "" else branches.MAIN
    repo = git._ReadRepository(git.repo_path(root, slug))
    tip = repo.refs.get(picked)
    if tip is None:
        if picked == branches.MAIN and not repo.refs:
            return None
        raise FileNotFoundError("Branch not found")
    tree, _, _ = repo.get_commit(tip)
    rankings = {name.lower(): (i, name) for i, name in enumerate(README_NAMES)}
    choices = []
    for mode, name, oid in repo.tree(tree):
        match = rankings.get(name.lower())
        if mode != DIR and match is not None:
            rank, canonical = match
            choices.append((rank, name != canonical, name, oid))
    if not choices:
        return None
    _, _, name, oid = min(choices)
    kind, text = _blob_text(repo, oid, MAX_README_BYTES)
    return {"path": name.decode("ascii"), "kind": kind, "text": text}


def _compare(repo, source, target, source_head, target_head, cache, *, include_patches=False):
    source_history = _history(repo, source_head, cache)
    target_history = _history(repo, target_head, cache)
    missing_target = source_history - target_history
    missing_source = target_history - source_history
    if source_head == target_head:
        relation = "equal"
    elif target_head in source_history:
        relation = "fast-forward"
    elif source_head in target_history:
        relation = "source-behind"
    elif not source_history.isdisjoint(target_history):
        relation = "diverged"
    else:
        relation = "unrelated"
    file_diff = _Diff(repo)
    file_diff.walk(cache[target_head][0], cache[source_head][0])
    source_commits = _commits(missing_target, cache)
    target_commits = _commits(missing_source, cache)
    result = {
        "source": source, "target": target, "source_head": source_head, "target_head": target_head,
        "relation": relation, "can_merge": relation == "fast-forward",
        "ahead": len(missing_target), "behind": len(missing_source),
        "source_commits": source_commits, "target_commits": target_commits,
        "commits_truncated": len(missing_target) > len(source_commits) or len(missing_source) > len(target_commits),
        "changes": file_diff.rows, "truncated": file_diff.truncated,
    }
    if include_patches:
        result["patches_truncated"] = _patches(repo, file_diff)
    return result


def compare(root, slug, source, target):
    """Compare target-tip to source-tip, not merge-base to source."""
    repo, source_head, target_head = _read_pair(root, slug, source, target)
    return _compare(repo, source, target, source_head, target_head, {})


def compare_pinned(root, slug, source, target, expected_source, expected_target):
    """Compare previously authorized PR tips proved reachable on their branches.

    The caller obtains expected IDs exclusively from a stored authorized PR.
    The method never opens arbitrary IDs as roots; a pin must have already
    been loaded as a commit in a bounded walk from its corresponding live ref.
    """
    _check_oid(expected_source)
    _check_oid(expected_target)
    repo, actual_source, actual_target = _read_pair(root, slug, source, target)
    cache = {}
    live_source = _history(repo, actual_source, cache)
    live_target = _history(repo, actual_target, cache)
    if expected_source not in live_source or expected_target not in live_target:
        raise Conflict("Pinned comparison is no longer reachable on its branches")
    data = _compare(repo, source, target, expected_source, expected_target, cache, include_patches=True)
    data.update(current_source_head=actual_source, current_target_head=actual_target,
                stale=(actual_source, actual_target) != (expected_source, expected_target))
    return data


def _identity(info):
    return info.st_dev, info.st_ino


def ref_witness(root, slug, branch, *, sync=False):
    """Return (oid, device, inode) from one loose ref FD, or None if absent.

    Packed refs have no per-branch inode and cannot be a publication receipt.
    With sync=True, verify the directory update is durable before accepting it.
    """
    _check_branch(branch)
    reader = git._receiver(git.repo_path(root, slug))
    value = forge_refs.read_loose(reader.refs, branch, sync=sync)
    if value is None:
        return None
    oid, dev, inode = value
    return _check_oid(oid.decode("ascii")), dev, inode


def _publish(source_ref, target_ref, expected_source, expected_target, before_publish, publication_guard):
    with target_ref._ref_parent() as (ref_dir, basename):
        return _publish_at(ref_dir, basename, source_ref, target_ref, expected_source,
                           expected_target, before_publish, publication_guard)


def _publish_at(ref_dir, basename, source_ref, target_ref, expected_source, expected_target,
                before_publish, publication_guard):
    lock = basename + ".lock"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    witness, renamed, synced = None, False, False
    try:
        try:
            fd = os.open(lock, flags, 0o600, dir_fd=ref_dir)
        except FileExistsError:
            raise Conflict("Target branch locked") from None
        with os.fdopen(fd, "wb") as stream:
            witness = _identity(os.fstat(stream.fileno()))
            stream.write(expected_source + b"\n")
            stream.flush()
            os.fsync(stream.fileno())

        def verify():
            target_ref._assert_ref_parent(ref_dir)
            if source_ref._current() != expected_source or target_ref._current() != expected_target:
                raise Conflict("Branches changed; compare again")
            info = os.stat(lock, dir_fd=ref_dir, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or _identity(info) != witness:
                raise Conflict("Branch lock changed")

        verify()
        os.fsync(ref_dir)
        if before_publish is not None:
            before_publish(*witness)
        try:
            with publication_guard() if publication_guard is not None else nullcontext():
                verify()
                os.replace(lock, basename, src_dir_fd=ref_dir, dst_dir_fd=ref_dir)
                renamed = True
                os.fsync(ref_dir)
                synced = True
        except Exception as exc:
            if renamed:
                raise PublicationUncertain("Ref advanced; final publication not verified") from exc
            raise
        if not renamed:
            raise Conflict("Branch was not advanced")
        if not synced:
            raise PublicationUncertain("Ref advanced; final publication not verified")
    finally:
        if witness is not None and not renamed:
            try:
                if _identity(os.stat(lock, dir_fd=ref_dir, follow_symlinks=False)) == witness:
                    os.unlink(lock, dir_fd=ref_dir)
            except FileNotFoundError:
                pass


def merge_ff(root, slug, source, target, expected_source, expected_target, *,
             before_publish=None, publication_guard=None):
    """Advance the existing target ref to the existing source tip once.

    Optional durability callback records (device,inode) before rename.
    The optional publication guard holds an authorization/DB transaction
    through the ref recheck, rename, and final directory sync. The caller
    must keep its repo guard through both callbacks.
    """
    _check_oid(expected_source)
    _check_oid(expected_target)
    repo, source_head, target_head = _read_pair(root, slug, source, target)
    if (source_head, target_head) != (expected_source, expected_target):
        raise Conflict("Branches changed; compare again")
    if source_head == target_head:
        raise Conflict("Branches are already equal")

    source_ref = branches._NamedReceive(repo.reader, source, repo.refs)
    target_ref = branches._NamedReceive(repo.reader, target, repo.refs)
    new, old = source_head.encode("ascii"), target_head.encode("ascii")
    # Source is an already-advertised tip, never an arbitrary expected OID.
    # Prove old-target commit membership while revalidating the entire source
    # closure and its native exportability. All other advertised tips persist.
    try:
        packs, _ = target_ref._known_packs(repo.deadline)
        try:
            target_ref._graph(old, new, set(), packs, repo.deadline)
        except legacy.Refused as exc:
            if str(exc) == "non-fast-forward":
                raise Conflict("Target cannot fast-forward") from None
            raise
        _publish(source_ref, target_ref, new, old, before_publish, publication_guard)
        return source_head
    finally:
        target_ref.close()
