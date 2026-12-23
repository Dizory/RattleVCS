"""Read-only, bounded PR comparison over current Large Git branches.

The caller supplies a Forge catalogue root and holds the authorized repo guard.
User/stored pins are witnesses, never read roots. Native, verified object links
confer reachability; neither arbitrary blob IDs nor working-tree paths are read.
All returned labels and patches are plain text and must be escaped by the UI.
"""
from difflib import unified_diff
import os
import time
import unicodedata

import forge_compare as ordinary
import forge_git as git
import forge_large_browse as browse
import forge_large_graph as graph
import forge_large_multi as multi
import forge_large_objects as objects
import forge_refs as refs
import forge_source_archive as archive
from graph_links import commit_wire, tree_wire
from rv import safe_name

# Web comparison budgets are fixed for both classic and extended Large Git,
# independent of their transfer/storage limits.
WORK_SECONDS = 15
MAX_HISTORY = 384
MAX_HISTORY_LINKS = 2048
MAX_HISTORY_STEPS = 8192
MAX_COMMIT_BYTES = 8 * objects.MIB
MAX_TREES = 256
MAX_TREE_LINKS = 4096
MAX_TREE_BYTES = 4 * objects.MIB
MAX_CHANGES = 256
MAX_CHANGE_BYTES = 128 * 1024
MAX_DIFF_STEPS = 8192
MAX_PATCH_FILES = 8
MAX_PATCH_BLOB = 32 * 1024
MAX_PATCH_LINES = 400
MAX_PATCH_FILE_BYTES = 24 * 1024
MAX_PATCH_BYTES = 80 * 1024

DIR = b"40000"
Conflict = ordinary.Conflict


class CompareUnavailable(ValueError):
    """The selected repository/objects could not be safely compared."""


class CompareLimit(CompareUnavailable):
    """A fixed web-comparison work budget was exceeded."""


class _TreeLimit(Exception):
    """The file list can be truncated without invalidating the verified DAG."""


class _BlobTooLarge(Exception):
    """Do not materialize or classify this blob as text/binary."""


def _time(deadline):
    if time.monotonic() >= deadline:
        raise CompareLimit("Large Git comparison deadline exceeded")


def _live(state, deadline):
    _time(deadline)
    return multi._snapshot(state, deadline)[0]


def _identity(state):
    return (state.mount, state.limits,
            *(refs.identity(os.fstat(fd)) for fd in (state.root, state.objects, state.heads)))


class _Reader:
    def __init__(self, state, deadline):
        self.state, self.deadline = state, deadline
        self.commits, self.trees, self.blobs = {}, {}, {}
        self.commit_bytes = self.tree_bytes = self.parent_links = self.tree_links = self.history_steps = 0

    def _checked_object(self, oid, kind, budget):
        _time(self.deadline)
        data = bytearray()

        def header(_kind, size):
            if budget is not None:
                budget(size)

        browse._stream_object(self.state, oid, kind, self.deadline, header=header, accept=data.extend)
        _time(self.deadline)
        return bytes(data)

    def commit(self, oid):
        if oid in self.commits:
            return self.commits[oid]
        if len(self.commits) >= MAX_HISTORY:
            raise CompareLimit("Large Git comparison commit count exceeded")

        def budget(size):
            self.commit_bytes += size
            if self.commit_bytes > MAX_COMMIT_BYTES:
                raise CompareLimit("Large Git comparison commit-byte budget exceeded")

        try:
            body = self._checked_object(oid, b"commit", budget)
            tree, parents, message = commit_wire(body, lambda op: graph._native(op, 345, self.deadline))
        except CompareLimit:
            raise
        except (OSError, ValueError):
            _time(self.deadline)
            raise CompareUnavailable("Committed Large Git history is unavailable") from None
        parents = tuple(commit.hex() for commit in parents)
        if len(set(parents)) != len(parents):
            raise CompareUnavailable("Large Git commit has duplicate parents")
        self.parent_links += len(parents)
        if self.parent_links > MAX_HISTORY_LINKS:
            raise CompareLimit("Large Git comparison parent-link budget exceeded")
        row = tree.hex(), parents, git._subject(message)
        self.commits[oid] = row
        return row

    def history(self, tip, *, cache_only=False):
        reached, active = set(), set()
        work = [(tip, False)]
        while work:
            _time(self.deadline)
            self.history_steps += 1
            if self.history_steps > MAX_HISTORY_STEPS:
                raise CompareLimit("Large Git comparison traversal budget exceeded")
            oid, leaving = work.pop()
            if leaving:
                active.remove(oid)
                continue
            if oid in active:
                raise CompareUnavailable("Large Git commit ancestry contains a cycle")
            if oid in reached:
                continue
            if cache_only and oid not in self.commits:
                raise CompareUnavailable("Invalid verified Large Git ancestry")
            _, parents, _ = self.commit(oid)
            reached.add(oid)
            active.add(oid)
            work.append((oid, True))
            work.extend((parent, False) for parent in reversed(parents))
        return reached

    def tree(self, oid):
        if oid is None:
            return {}, {}
        if oid in self.trees:
            return self.trees[oid]
        if len(self.trees) >= MAX_TREES:
            raise _TreeLimit()

        def budget(size):
            self.tree_bytes += size
            if self.tree_bytes > MAX_TREE_BYTES:
                raise _TreeLimit()

        def native(op):
            out = graph._native(op, objects.MAX_METADATA + 4, self.deadline)
            if len(out) >= 4 and int.from_bytes(out[:4], "big") > MAX_TREE_LINKS - self.tree_links:
                raise _TreeLimit()
            return out

        members, labels, case_names = {}, {}, {}
        previous = None
        try:
            body = self._checked_object(oid, b"tree", budget)
            rows = tree_wire(body, native, limit=MAX_TREE_LINKS)
            self.tree_links += len(rows)
            for mode, name, child in rows:
                _time(self.deadline)
                safe_name(name)
                key = name + (b"/" if mode == DIR else b"")
                if name in members or (previous is not None and key <= previous):
                    raise CompareUnavailable("Invalid committed Large Git tree order")
                members[name] = (mode, child.hex())
                previous = key
                try:
                    label, portable = archive._member_name(name)
                except archive.ArchiveUnsupported:
                    continue
                if portable in case_names:
                    labels.pop(case_names[portable], None)
                else:
                    case_names[portable] = name
                    labels[name] = label
        except CompareUnavailable:
            raise
        except (OSError, ValueError):
            _time(self.deadline)
            raise CompareUnavailable("Committed Large Git tree is unavailable") from None
        self.trees[oid] = (members, labels)
        return members, labels

    def text_blob(self, oid):
        if oid is None:
            return "text", ""
        if oid in self.blobs:
            return self.blobs[oid]

        def budget(size):
            if size > MAX_PATCH_BLOB:
                raise _BlobTooLarge()

        try:
            body = self._checked_object(oid, b"blob", budget)
        except _BlobTooLarge:
            return "too-large", None
        except CompareLimit:
            raise
        except (OSError, ValueError):
            _time(self.deadline)
            raise CompareUnavailable("Committed Large Git blob is unavailable") from None
        try:
            text = body.decode("utf-8", "strict")
        except UnicodeDecodeError:
            row = "binary", None
        else:
            if ordinary.TEXT_CONTROL.search(text):
                row = "binary", None
            elif any(ch not in "\r\n\t" and unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in text):
                row = "not-previewed", None
            else:
                row = "text", text
        self.blobs[oid] = row
        return row


class _Changes:
    def __init__(self, reader):
        self.reader = reader
        self.rows, self.pairs = [], []
        self.remaining, self.steps = MAX_CHANGE_BYTES, MAX_DIFF_STEPS
        self.clipped, self.stopped = False, False

    def emit(self, label, size, status, prev, next_):
        if len(self.rows) >= MAX_CHANGES or size > self.remaining:
            self.clipped = self.stopped = True
            return
        self.remaining -= size
        self.rows.append({"path": label, "status": status,
                          "old_mode": prev[0].decode("ascii") if prev else None,
                          "new_mode": next_[0].decode("ascii") if next_ else None})
        self.pairs.append((prev, next_))

    def walk(self, old, new, prefix="", prefix_bytes=0, depth=0, old_parents=frozenset(), new_parents=frozenset()):
        if self.stopped or old == new:
            return
        _time(self.reader.deadline)
        if depth >= git.MAX_PATH_COMPONENTS:
            self.clipped = True
            return
        if old in old_parents or new in new_parents:
            raise CompareUnavailable("Large Git tree links contain a cycle")
        if old is not None:
            old_parents = old_parents | {old}
        if new is not None:
            new_parents = new_parents | {new}
        try:
            left, left_labels = self.reader.tree(old)
            right, right_labels = self.reader.tree(new)
        except _TreeLimit:
            self.clipped = self.stopped = True
            return

        for raw in sorted(left.keys() | right.keys()):
            _time(self.reader.deadline)
            if self.stopped or self.steps <= 0:
                self.clipped = self.stopped = True
                return
            self.steps -= 1
            prev, next_ = left.get(raw), right.get(raw)
            if prev == next_:
                continue
            if (prev is not None and raw not in left_labels) or (next_ is not None and raw not in right_labels):
                # Omit an ambiguous/nonportable spelling; never normalize it
                # into a name that points to a different committed file.
                self.clipped = True
                continue
            size = prefix_bytes + bool(prefix) + len(raw)
            if size > git.MAX_PATH_BYTES:
                self.clipped = True
                continue
            label = (left_labels if prev is not None else right_labels)[raw]
            if prefix:
                label = prefix + "/" + label
            old_dir = prev is not None and prev[0] == DIR
            new_dir = next_ is not None and next_[0] == DIR
            if old_dir or new_dir:
                if prev is not None and not old_dir:
                    self.emit(label, size, "D", prev, None)
                self.walk(prev[1] if old_dir else None, next_[1] if new_dir else None,
                          label, size, depth + 1, old_parents, new_parents)
                if self.stopped:
                    return
                if next_ is not None and not new_dir:
                    self.emit(label, size, "A", None, next_)
            else:
                self.emit(label, size, "A" if prev is None else "D" if next_ is None else "M", prev, next_)


def _patch(reader, path, prev, next_, limit):
    left, right = ordinary._patch_path(b"a", path), ordinary._patch_path(b"b", path)
    pieces = [f"diff --git {left} {right}\n"]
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
    oldkind, oldtext = reader.text_blob(oldoid)
    if oldkind != "text":
        return oldkind, None
    newkind, newtext = reader.text_blob(newoid)
    if newkind != "text":
        return newkind, None
    if any(text.count("\n") + bool(text and not text.endswith("\n")) > MAX_PATCH_LINES
           for text in (oldtext, newtext)):
        return "too-large", None
    for line in unified_diff(ordinary._lines(oldtext), ordinary._lines(newtext),
                             fromfile=left if prev else "/dev/null", tofile=right if next_ else "/dev/null", n=3):
        _time(reader.deadline)
        piece = line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
        used += len(piece.encode("utf-8"))
        if used > limit:
            return "too-large", None
        pieces.append(piece)
    return "text", "".join(pieces)


def _previews(changes):
    remaining, clipped, binary = MAX_PATCH_BYTES, changes.clipped, 0
    for index, (row, (prev, next_)) in enumerate(zip(changes.rows, changes.pairs)):
        _time(changes.reader.deadline)
        if index >= MAX_PATCH_FILES or remaining <= 0:
            kind, patch = "not-previewed", None
        else:
            kind, patch = _patch(changes.reader, row["path"], prev, next_, min(remaining, MAX_PATCH_FILE_BYTES))
        if patch is not None:
            remaining -= len(patch.encode("utf-8"))
        row.update(diff_kind=kind, diff=patch)
        if kind in ("too-large", "not-previewed"):
            clipped = True
        elif kind == "binary":
            binary += 1
    return clipped, binary


def heads(root, slug):
    """Get read-only short branch names/tips for an authorized catalogue repo."""
    path = git.repo_path(root, slug)
    deadline = time.monotonic() + WORK_SECONDS
    try:
        with graph._repo(path, multiref=True) as state:
            return _live(state, deadline)
    except CompareLimit:
        raise
    except (OSError, ValueError):
        _time(deadline)
        raise CompareUnavailable("Large Git branch catalogue is unavailable") from None


def compare_pinned(root, slug, source, target, expected_source, expected_target):
    """Use only the current branches to prove each stored pin before comparing."""
    if not refs.good_branch(source) or not refs.good_branch(target):
        raise ValueError("Invalid Large Git branch name")
    graph._oid(expected_source)
    graph._oid(expected_target)
    path = git.repo_path(root, slug)
    deadline = time.monotonic() + WORK_SECONDS
    try:
        with graph._repo(path, multiref=True) as state:
            binding = _identity(state)
            live = _live(state, deadline)
            try:
                current_source, current_target = live[source], live[target]
            except KeyError:
                raise FileNotFoundError("Selected Large Git branch not found") from None
            reader = _Reader(state, deadline)
            live_source = reader.history(current_source)
            live_target = reader.history(current_target)
            if expected_source not in live_source or expected_target not in live_target:
                raise Conflict("Pinned comparison is no longer reachable on its branches")
            src = live_source if expected_source == current_source else reader.history(expected_source, cache_only=True)
            dst = live_target if expected_target == current_target else reader.history(expected_target, cache_only=True)
            left_only, right_only = src - dst, dst - src
            if expected_source == expected_target:
                relation = "equal"
            elif expected_target in src:
                relation = "fast-forward"
            elif expected_source in dst:
                relation = "source-behind"
            elif src.isdisjoint(dst):
                relation = "unrelated"
            else:
                relation = "diverged"

            changes = _Changes(reader)
            changes.walk(reader.commits[expected_target][0], reader.commits[expected_source][0])
            patches_truncated, binary = _previews(changes)
            src_rows = ordinary._commits(left_only, reader.commits)
            dst_rows = ordinary._commits(right_only, reader.commits)

            # Reopen the catalogue binding and recheck these exact current
            # branch names; no results leak if a snapshot changed during I/O.
            with graph._repo(git.repo_path(root, slug), multiref=True) as final:
                now = _live(final, deadline)
                if (_identity(final) != binding or
                        (now.get(source), now.get(target)) != (current_source, current_target)):
                    raise Conflict("Large Git branches changed during comparison")
            _time(deadline)

        return {
            "source": source, "target": target, "source_head": expected_source, "target_head": expected_target,
            "current_source_head": current_source, "current_target_head": current_target,
            "stale": (current_source, current_target) != (expected_source, expected_target),
            "relation": relation, "can_merge": relation == "fast-forward",
            "ahead": len(left_only), "behind": len(right_only),
            "source_commits": src_rows, "target_commits": dst_rows,
            "commits_truncated": len(left_only) > len(src_rows) or len(right_only) > len(dst_rows),
            "changes": changes.rows, "truncated": changes.clipped, "patches_truncated": patches_truncated,
            "binary_count": binary, "binary_count_exact": not patches_truncated,
        }
    except (FileNotFoundError, Conflict, CompareUnavailable):
        raise
    except (OSError, ValueError):
        _time(deadline)
        raise CompareUnavailable("Large Git comparison is unavailable") from None
