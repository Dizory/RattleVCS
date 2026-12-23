"""Conservative three-way PR merge using the shipped native Rattle codecs.

The caller holds the authorized repository guard across preview/publication.
No checkout, merge drivers, working-tree filters, or system Git are used.
"""
from contextlib import closing, nullcontext
from difflib import SequenceMatcher
from heapq import heapify, heappop, heappush
import os
from pathlib import Path
import stat
import tempfile
import time

import forge_auth as auth
import forge_branches as branches
import forge_compare as cmp
import forge_git as git
import forge_refs as refs
import receive_pack as legacy

DIR = b"40000"
WORK_SECONDS = 18
MAX_PATH_STEPS = 8192
MAX_CONFLICTS = 16
MAX_TEXT = 32 * 1024
MAX_LINES = 400
MAX_TEXT_WORK = 256 * 1024
MAX_NEW_OBJECTS = legacy.MAX_LOOSE_INCOMING
MAX_NEW_BYTES = legacy.MAX_LOOSE_BYTES
_MISSING = object()


class _Limit(ValueError):
    pass


class _FileConflict(ValueError):
    pass


def _unique_base(repo, source, target, cache, common):
    # The common ancestors are downward closed. Their maximal nodes are
    # precisely the common nodes which have no immediate common child.
    best = common - {p for oid in common for p in cache[oid][1]}
    if len(best) != 1:
        return None

    # Independently validate the unique selection against native Rattle's
    # merge-base operator on the same bounded parent-first DAG.
    remaining = {oid: len(record[1]) for oid, record in cache.items()}
    children = {oid: [] for oid in cache}
    for oid, (_, parents, _) in cache.items():
        for parent in parents:
            children[parent].append(oid)
    ready = [oid for oid, count in remaining.items() if not count]
    heapify(ready)
    ordered, indexes, rows = [], {}, bytearray()
    while ready:
        oid = heappop(ready)
        indexes[oid] = len(ordered)
        ordered.append(oid)
        parents = sorted(indexes[p] for p in cache[oid][1])
        rows.append(len(parents))
        for index in parents:
            rows.extend(index.to_bytes(2, "big"))
        for child in children[oid]:
            remaining[child] -= 1
            if remaining[child] == 0:
                heappush(ready, child)
    if len(ordered) != len(cache):
        raise ValueError("Invalid merge history")
    payload = (b"B" + indexes[target].to_bytes(2, "big")
               + indexes[source].to_bytes(2, "big") + rows)
    verdict = repo._native(payload, 2)
    if len(verdict) != 2:
        raise ValueError("Invalid native merge-base verdict")
    index = int.from_bytes(verdict, "big")
    if index >= len(ordered) or ordered[index] not in best:
        raise ValueError("Native merge base disagrees with repository graph")
    return ordered[index]


def _pick(base, ours, theirs):
    if ours == theirs:
        return ours
    if ours == base:
        return theirs
    if theirs == base:
        return ours
    return _MISSING


def _edits(base, result):
    return [(lo, hi, tuple(result[start:end]))
            for tag, lo, hi, start, end in SequenceMatcher(None, base, result, autojunk=False).get_opcodes()
            if tag != "equal"]


def _merge_lines(base, ours, theirs):
    original = cmp._lines(base)
    sides = [_edits(original, cmp._lines(value)) for value in (ours, theirs)]
    # Treat touching edits, including simultaneous insertion and a replacement
    # at its boundary, as conflicts unless the underlying edits are identical.
    # This is deliberately stricter than choosing a silent side.
    for left in sides[0]:
        for right in sides[1]:
            if left != right and left[0] <= right[1] and right[0] <= left[1]:
                raise _FileConflict("overlap")
    out, pos = [], 0
    for start, end, lines in sorted(set(sides[0]) | set(sides[1])):
        out.extend(original[pos:start])
        out.extend(lines)
        pos = end
    out.extend(original[pos:])
    result = "".join(out)
    # A missing newline remains represented faithfully; edits cannot append
    # a new record after a previously nonterminated internal line silently.
    if cmp._lines(result) != out or len(result.encode("utf-8")) > MAX_TEXT:
        raise _FileConflict("too-large")
    return result.encode("utf-8")


class _Resolver:
    def __init__(self, repo):
        self.repo = repo
        self.generated = {}
        self.generated_bytes = 0
        self.conflicts = []
        self.conflicts_truncated = False
        self.steps = MAX_PATH_STEPS
        self.text_work = MAX_TEXT_WORK

    def _object(self, tag, body):
        raw = self.repo._native(b"P" + tag + body, legacy.MAX_OBJECT + 32)
        oid = self.repo._native(b"H" + raw, 20).hex()
        cmp._check_oid(oid)
        if oid not in self.generated:
            if len(self.generated) >= MAX_NEW_OBJECTS or self.generated_bytes + len(raw) > MAX_NEW_BYTES:
                raise _Limit("generated-objects")
            self.generated[oid] = raw
            self.generated_bytes += len(raw)
        elif self.generated[oid] != raw:
            raise ValueError("Inconsistent generated object ID")
        return oid

    def _tree(self, value):
        return {name: (mode, child) for mode, name, child in self.repo.tree(value[1])} if value else {}

    def _conflict(self, path, reason):
        if len(self.conflicts) < MAX_CONFLICTS:
            self.conflicts.append({"path": path.decode("utf-8", errors="backslashreplace"), "reason": reason})
        else:
            self.conflicts_truncated = True

    def _text(self, oid):
        status, content = cmp._blob_text(self.repo, oid, MAX_TEXT)
        if status != "text":
            raise _FileConflict(status)
        if content.count("\n") + bool(content and not content.endswith("\n")) > MAX_LINES:
            raise _FileConflict("too-large")
        self.text_work -= len(content.encode("utf-8"))
        if self.text_work < 0:
            raise _Limit("text-work")
        return content

    def _entry(self, base, ours, theirs, path, depth):
        selected = _pick(base, ours, theirs)
        if selected is not _MISSING:
            return selected
        items = [entry for entry in (base, ours, theirs) if entry is not None]
        dirs = sum(entry[0] == DIR for entry in items)
        if dirs and dirs != len(items):
            raise _FileConflict("file-directory")
        if dirs:
            return self._directory(base, ours, theirs, path, depth)
        if base is None:
            raise _FileConflict("add-add")
        if ours is None or theirs is None:
            raise _FileConflict("modify-delete")
        mode = _pick(base[0], ours[0], theirs[0])
        if mode is _MISSING:
            raise _FileConflict("mode")
        oid = _pick(base[1], ours[1], theirs[1])
        if oid is _MISSING:
            result = _merge_lines(self._text(base[1]), self._text(ours[1]), self._text(theirs[1]))
            oid = self._object(b"B", result)
        return mode, oid

    def _directory(self, base, ours, theirs, path, depth):
        if depth >= git.MAX_PATH_COMPONENTS:
            raise _Limit("path-depth")
        left, middle, right = (self._tree(value) for value in (base, ours, theirs))
        names = sorted(left.keys() | middle.keys() | right.keys())
        if any(name.lower() == b".gitattributes" for name in names):
            raise _FileConflict("attributes")
        result = []
        for name in names:
            self.steps -= 1
            if self.steps < 0 or time.monotonic() > self.repo.deadline:
                raise _Limit("tree-work")
            rest = path + b"/" + name if path else name
            if len(rest) > git.MAX_PATH_BYTES:
                self._conflict(rest[:git.MAX_PATH_BYTES], "unsafe-path")
                continue
            try:
                rest.decode("utf-8")
            except UnicodeDecodeError:
                self._conflict(rest, "unsafe-path")
                continue
            try:
                value = self._entry(left.get(name), middle.get(name), right.get(name), rest, depth + 1)
            except _FileConflict as exc:
                self._conflict(rest, str(exc))
                continue
            if value is not None:
                mode, oid = value
                result.append((name + (b"/" if mode == DIR else b""), mode + b" " + name + b"\0" + bytes.fromhex(oid)))
        # Conflict paths already cause a complete abort; do not generate
        # pruned replacement trees and risk an accidental apparent success.
        if self.conflicts:
            return None
        if not result and path:
            return None
        body = b"".join(row for _, row in sorted(result))
        return DIR, self._object(b"T", body)

    def root_tree(self, base, ours, theirs):
        try:
            return self._entry((DIR, base), (DIR, ours), (DIR, theirs), b"", 0)
        except _FileConflict as exc:
            self._conflict(b"", str(exc))
            return None


def _prepare(root, slug, source, target, expected_source, expected_target):
    cmp._check_oid(expected_source)
    cmp._check_oid(expected_target)
    started = time.monotonic()
    repo, source_head, target_head = cmp._read_pair(root, slug, source, target)
    if (source_head, target_head) != (expected_source, expected_target):
        raise cmp.Conflict("Branches changed; compare again")
    repo.deadline = started + WORK_SECONDS
    cache = {}
    source_history = cmp._history(repo, source_head, cache)
    target_history = cmp._history(repo, target_head, cache)

    report = {"status": "not-diverged", "merge_base": None, "conflicts": [], "conflicts_truncated": False}
    if source_head in target_history or target_head in source_history:
        return report, repo, None, None
    common = source_history & target_history
    if not common:
        report["status"] = "unrelated"
        return report, repo, None, None
    base = _unique_base(repo, source_head, target_head, cache, common)
    if base is None:
        report["status"] = "ambiguous"
        return report, repo, None, None
    report["merge_base"] = base
    resolver = _Resolver(repo)
    try:
        # External merge attributes are not part of this bounded policy.
        if os.path.lexists(repo.git / "info" / "attributes"):
            raise _Limit("attributes")
        tree = resolver.root_tree(cache[base][0], cache[target_head][0], cache[source_head][0])
        # Retain space for the actual server-authored commit.
        if len(resolver.generated) >= MAX_NEW_OBJECTS or resolver.generated_bytes + 1024 > MAX_NEW_BYTES:
            raise _Limit("generated-objects")
    except _Limit as exc:
        report.update(status="unsupported", reason=str(exc))
        return report, repo, None, None
    if resolver.conflicts:
        report.update(status="conflicted", conflicts=resolver.conflicts,
                      conflicts_truncated=resolver.conflicts_truncated)
        return report, repo, None, None
    if tree is None or tree[0] != DIR:
        raise ValueError("Merge did not produce a root tree")
    report["status"] = "mergeable3"
    return report, repo, resolver, tree[1]


def assess(root, slug, source, target, expected_source, expected_target):
    """Preview a clean diverged merge; no staged writes or public ref changes."""
    report, _, _, _ = _prepare(root, slug, source, target, expected_source, expected_target)
    return report


def _commit(resolver, tree, source, target, source_oid, target_oid, actor):
    identity = f"{actor} <{actor}@users.noreply.forge.local> {int(time.time())} +0000\n"
    body = (f"tree {tree}\nparent {target_oid}\nparent {source_oid}\n"
            f"author {identity}committer {identity}\nMerge branch '{source}' into '{target}'\n")
    return resolver._object(b"C", body.encode("ascii"))


def _identity(info):
    return info.st_dev, info.st_ino


def _publish(source_ref, target_ref, expected_source, expected_target, result, loose,
             deadline, before_publish, publication_guard):
    installed, newdirs, touched = [], [], set()
    witness, renamed, synced = None, False, False
    with refs.parent(target_ref.refs, target_ref.branch, repo=target_ref.repo) as (ref_fd, name):
        lock = name + ".lock"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            try:
                fd = os.open(lock, flags, 0o600, dir_fd=ref_fd)
            except FileExistsError:
                raise cmp.Conflict("Target branch locked") from None
            with os.fdopen(fd, "wb") as stream:
                witness = _identity(os.fstat(stream.fileno()))
                stream.write(result.encode("ascii") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())

            def verify():
                refs.check_parent_identity(target_ref.refs, target_ref.branch, ref_fd)
                if source_ref._current() != expected_source or target_ref._current() != expected_target:
                    raise cmp.Conflict("Branches changed; compare again")
                info = os.stat(lock, dir_fd=ref_fd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or _identity(info) != witness:
                    raise cmp.Conflict("Branch lock changed")

            verify()
            # New objects are immutable and fully validated. Install the
            # complete set before moving any ref; unlike a pair of pack files,
            # each published loose object needs only one atomic link.
            for oid, source, canonical in loose:
                fan = target_ref.obj / oid[:2].decode("ascii")
                dest = fan / oid[2:].decode("ascii")
                try:
                    fan.mkdir(mode=0o700)
                    newdirs.append(fan)
                except FileExistsError:
                    legacy.check_dir(fan)
                touched.add(fan)
                try:
                    target_ref._install_immutable(source, dest, installed)
                except FileExistsError:
                    packed = legacy.read_regular(dest, legacy.MAX_COMPRESSED)
                    raw = target_ref._native(target_ref.loose, (), b"D" + packed, legacy.MAX_OBJECT + 32, deadline)
                    if raw != canonical:
                        raise ValueError("Existing loose merge object differs")
            for fan in touched:
                legacy.fsync_dir(fan)
            if newdirs:
                legacy.fsync_dir(target_ref.obj)
            os.fsync(ref_fd)
            if before_publish is not None:
                before_publish(*witness, result)
            try:
                with publication_guard() if publication_guard is not None else nullcontext():
                    verify()
                    os.replace(lock, name, src_dir_fd=ref_fd, dst_dir_fd=ref_fd)
                    renamed = True
                    os.fsync(ref_fd)
                    synced = True
            except Exception as exc:
                if renamed:
                    raise cmp.PublicationUncertain("Ref advanced; final publication not verified") from exc
                raise
            if not renamed:
                raise cmp.Conflict("Branch was not advanced")
            if not synced:
                raise cmp.PublicationUncertain("Ref advanced; final publication not verified")
        finally:
            if not renamed:
                try:
                    for path, dev, ino in reversed(installed):
                        try:
                            if _identity(path.lstat()) == (dev, ino):
                                path.unlink()
                        except FileNotFoundError:
                            pass
                    for directory in reversed(newdirs):
                        try:
                            directory.rmdir()
                        except OSError:
                            pass
                finally:
                    if witness is not None:
                        try:
                            info = os.stat(lock, dir_fd=ref_fd, follow_symlinks=False)
                            if _identity(info) == witness:
                                os.unlink(lock, dir_fd=ref_fd)
                        except FileNotFoundError:
                            pass


def merge(root, slug, source, target, expected_source, expected_target, *, actor="forge",
          before_publish=None, publication_guard=None):
    """Publish a native-validated two-parent commit via guarded CAS."""
    if not auth.good_username(actor):
        raise ValueError("Invalid merge actor")
    report, repo, resolver, tree = _prepare(root, slug, source, target, expected_source, expected_target)
    if report["status"] != "mergeable3":
        raise cmp.Conflict("Cannot merge: " + report["status"])
    result = _commit(resolver, tree, source, target, expected_source, expected_target, actor)

    with (closing(branches._NamedReceive(repo.reader, source, repo.refs)) as source_ref,
          closing(branches._NamedReceive(repo.reader, target, repo.refs)) as target_ref):
        _stage_and_publish(repo, resolver, result, source_ref, target_ref,
                           expected_source, expected_target, before_publish, publication_guard)
    return result


def _stage_and_publish(repo, resolver, result, source_ref, target_ref, expected_source,
                       expected_target, before_publish, publication_guard):
    deadline = repo.deadline
    packs, _ = target_ref._known_packs(deadline)
    already, _ = target_ref._trusted(packs, deadline)
    incoming = {oid.encode("ascii"): raw for oid, raw in resolver.generated.items()
                if oid.encode("ascii") not in already}
    if not incoming or result.encode("ascii") not in incoming:
        raise ValueError("New merge commit not staged")
    with tempfile.TemporaryDirectory(prefix=".rattle-quarantine-", dir=repo.git) as directory:
        stage = Path(directory)
        payload = bytearray(b"W" + len(incoming).to_bytes(4, "big"))
        for _, raw in sorted(incoming.items()):
            payload.extend(len(raw).to_bytes(4, "big"))
            payload.extend(raw)
        packed = target_ref._native(target_ref.loose, (), payload, legacy.MAX_PACK, deadline)
        if len(packed) < 32 or packed[:4] != b"PACK":
            raise ValueError("Invalid generated pack")
        index = target_ref._native(target_ref.index_pack, (), packed, legacy.MAX_LOCAL_INDEX, deadline)
        names = legacy.index_names(index, MAX_NEW_OBJECTS)
        if names != incoming.keys():
            raise ValueError("Generated pack index mismatch")
        pack_path = stage / ("pack-" + packed[-20:].hex() + ".pack")
        idx_path = pack_path.with_suffix(".idx")
        legacy.write_durable(pack_path, packed)
        legacy.write_durable(idx_path, index)
        # Reuse receive-pack's bounded reachability and native exportability
        # checks for the candidate and for the union with all current refs.
        _, verified = target_ref._graph(expected_target.encode("ascii"), result.encode("ascii"),
                                        names, packs, deadline, stage_pair=(names, idx_path, pack_path),
                                        collect_loose=True)
        if verified != incoming:
            raise ValueError("Generated merge closure was not fully validated")
        staged_loose = target_ref._stage_loose(stage, verified, deadline)
        _publish(source_ref, target_ref, expected_source.encode("ascii"), expected_target.encode("ascii"),
                 result, staged_loose, deadline, before_publish, publication_guard)
