"""Private, literal search of the selected live Git branch snapshot.

No regex/glob evaluation, shell, index, filesystem path from the caller, or
network. Reuses Forge's normal native Git reader and the verified Large Git
browse reader. Only tree links reachable from the pinned branch are followed.
"""
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
import re
from threading import BoundedSemaphore
import time
import unicodedata

import forge_auth as auth
import forge_git as git
import forge_large_browse as browse
import forge_large_graph as graph
import forge_large_mode as large_mode
import forge_large_objects as objects
import forge_refs as refs
import receive_pack

MIB = 1024 * 1024
MAX_ENTRIES = 512
MAX_OBJECT_READS = 448
MAX_TEXT_BYTES = 4 * MIB
MAX_READ_BYTES = 48 * MIB
MAX_FILE_BYTES = 128 * 1024
MAX_RESULTS = 40
MAX_OUTPUT_BYTES = 96 * 1024
MAX_QUERY_CHARS = 128
MAX_QUERY_BYTES = 256
MAX_SNIPPET = 240
WORK_SECONDS = 5
VERIFY_SECONDS = .7
LFS_VERSION = b"version https://git-lfs.github.com/spec/v1"
_LFS_OID = re.compile(rb"oid sha256:[0-9a-f]{64}")
_LFS_SIZE = re.compile(rb"size (?:0|[1-9][0-9]{0,18})")
_OID = re.compile(r"[0-9a-f]{40}", re.ASCII)


class SearchError(ValueError):
    """A safe error with no stored content or filesystem paths."""


class SearchStale(SearchError):
    """The exact branch tip changed or is no longer offered."""


class SearchBusy(SearchError):
    """The shared search gate refused the request without starting work."""


class SearchUnavailable(SearchError):
    """The selected repository could not be verified."""


class _Limit(Exception):
    pass


class _Oversized(Exception):
    pass


def _valid_oid(value):
    return type(value) is str and _OID.fullmatch(value) and value != "0" * 40


def _check_slug_branch(slug, branch):
    if not auth.good_slug(slug) or not refs.good_branch(branch):
        raise SearchError("invalid repository or branch")


@dataclass(frozen=True)
class Selection:
    query: str
    branch: str
    expected_tip: str
    path: str
    parts: tuple
    mode: str
    limit: int


def selection(slug, *, query, branch, expected_tip, path="", mode="content", limit=20):
    _check_slug_branch(slug, branch)
    if (type(query) is not str or not 1 <= len(query) <= MAX_QUERY_CHARS or not query.strip()
            or any(unicodedata.category(c).startswith("C") for c in query)
            or len(query.encode("utf-8")) > MAX_QUERY_BYTES):
        raise SearchError("invalid literal query")
    if not _valid_oid(expected_tip):
        raise SearchError("search requires an exact nonzero expected tip")
    if type(mode) is not str or mode not in ("path", "content") or type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
        raise SearchError("invalid search mode or result limit")
    try:
        parts = git._path_parts(path)
        if any(browse._display_name(name).encode("utf-8") != name for name in parts):
            raise ValueError()
    except (UnicodeError, ValueError, TypeError):
        raise SearchError("invalid search subtree") from None
    return Selection(query, branch, expected_tip, path, parts, mode, limit)


class SearchGate:
    """One worker, fast refusal, bounded timestamp-only per-repo cooldown."""

    def __init__(self, *, clock=time.monotonic):
        self._clock = clock
        self._slot = BoundedSemaphore(1)
        self._global = 0.
        self._repos = OrderedDict()

    @contextmanager
    def reserve(self, slug):
        if not self._slot.acquire(False):
            raise SearchBusy("search is busy")
        try:
            now = self._clock()
            if now < self._global or now < self._repos.get(slug, 0):
                raise SearchBusy("search is rate limited")
            self._global = now + .25
            self._repos[slug] = now + .8
            self._repos.move_to_end(slug)
            while len(self._repos) > 256:
                self._repos.popitem(last=False)
            yield
        finally:
            self._slot.release()


class _Budget:
    def __init__(self, limit, scan_until):
        self.limit = limit
        self.scan_until = scan_until
        self.state = dict(entries=0, object_reads=0, text_files=0, text_bytes=0, read_bytes=0)
        self.skipped = dict(binary=0, lfs=0, oversized=0, path_encoding=0)
        self.rows, self.output = [], 0
        self.reason = None

    def clock(self):
        if time.monotonic() >= self.scan_until:
            raise _Limit("time")

    def object(self, upper):
        self.clock()
        if self.state["object_reads"] >= MAX_OBJECT_READS:
            raise _Limit("objects")
        if self.state["read_bytes"] + upper > MAX_READ_BYTES:
            raise _Limit("read-bytes")
        self.state["object_reads"] += 1

    def record(self, path, line=None, snippet=None, span=None):
        if len(self.rows) >= self.limit:
            raise _Limit("results")
        size = len(path.encode("utf-8")) + (len(snippet.encode("utf-8")) if snippet else 0) + 72
        if self.output + size > MAX_OUTPUT_BYTES:
            raise _Limit("output")
        self.rows.append(dict(path=path, line=line, snippet=snippet, span=span))
        self.output += size

    def response(self, spec):
        return dict(branch=spec.branch, tip=spec.expected_tip, path=spec.path, mode=spec.mode,
                    results=self.rows, truncated=self.reason is not None, stop_reason=self.reason,
                    skipped=self.skipped, stats=self.state)


class _Normal:
    def __init__(self, path, until, budget=None):
        self.reader = git._ReadRepository(path, deadline=until)
        self.until, self.budget = until, budget

    def heads(self, *, fresh=False):
        if fresh:
            self.reader.deadline = self.until
            return self.reader._refs()
        return self.reader.refs

    def root(self, oid):
        _, raw = self._object(oid, b"C")
        from graph_links import commit_wire
        tree, _, _ = commit_wire(raw, lambda op: self.reader._native(op, 345))
        return tree.hex()

    def _object(self, oid, expected):
        # The normal native packed/loose reader may need the full object before
        # it can report its exact size. Reserve its hard ceiling beforehand.
        self.budget.object(receive_pack.MAX_OBJECT)
        kind, data = self.reader.get(oid)
        self.budget.state["read_bytes"] += len(data)
        if kind != expected or len(data) > receive_pack.MAX_OBJECT:
            raise SearchUnavailable("invalid native object")
        return kind, data

    def tree(self, oid):
        _, raw = self._object(oid, b"T")
        return tuple(self.reader.parse_tree(raw))

    def blob(self, oid):
        _, raw = self._object(oid, b"B")
        return raw if len(raw) <= MAX_FILE_BYTES else None


class _Large:
    def __init__(self, state, multiref, until, budget=None):
        self.state, self.multiref, self.until, self.budget = state, multiref, until, budget

    def heads(self, *, fresh=False):
        if not self.multiref:
            tip = graph._tip(self.state)
            return {"main": tip} if tip else {}
        import forge_large_multi as multi
        return multi._snapshot(self.state, self.until)[0]

    def _object(self, oid, expected):
        body = bytearray()
        upper = max(objects.CHUNK + objects.MAX_HEADER, MAX_FILE_BYTES if expected == b"blob" else objects.MAX_METADATA)
        self.budget.object(upper)
        def header(_, size):
            if expected == b"blob" and size > MAX_FILE_BYTES:
                raise _Oversized()
        try:
            _, size = browse._stream_object(self.state, oid, expected, self.budget.scan_until,
                                           header=header, accept=body.extend)
        except _Oversized:
            # Only a header-sized first decode is necessary. Charge the full
            # verifier's chunk+header ceiling conservatively, not file bytes.
            self.budget.state["read_bytes"] += objects.CHUNK + objects.MAX_HEADER
            return None
        self.budget.state["read_bytes"] += size
        return bytes(body)

    def root(self, oid):
        from graph_links import commit_wire
        body = self._object(oid, b"commit")
        tree, _, _ = commit_wire(body, lambda op: graph._native(op, 345, self.budget.scan_until))
        return tree.hex()

    def tree(self, oid):
        from graph_links import tree_wire
        body = self._object(oid, b"tree")
        rows = tree_wire(body, lambda op: graph._native(op, objects.MAX_METADATA + 4, self.budget.scan_until),
                         limit=self.state.limits.graph_links)
        return tuple((mode, raw, target.hex()) for mode, raw, target in rows)

    def blob(self, oid):
        return self._object(oid, b"blob")


@contextmanager
def _reader(service, slug, until, budget=None):
    path = git.repo_path(service.root, slug)
    if large_mode.mode(path):
        from forge_large_browse_routes import _repository
        path = _repository(service, slug)
        multiref = getattr(service, "branch_enabled", False) is True
        if not service.stream_slots.acquire(False):
            raise SearchBusy("large repository is busy")
        try:
            with graph._repo(path, multiref=True) if multiref else graph._repo(path) as state:
                yield _Large(state, multiref, until, budget), multiref
        finally:
            service.stream_slots.release()
    else:
        normal = _Normal(path, until, budget)
        if budget is not None:
            normal.reader.deadline = budget.scan_until
        yield normal, None


def _lfs(data):
    if len(data) > 1024:
        return False
    rows = data.splitlines()
    return bool(len(rows) >= 3 and rows[0] == LFS_VERSION and _LFS_OID.fullmatch(rows[-2])
                and _LFS_SIZE.fullmatch(rows[-1]) and all(row.startswith(b"ext-") for row in rows[1:-2]))


def _snippet(line, at, width):
    begin = max(0, at - 64)
    end = min(len(line), begin + MAX_SNIPPET)
    # Keep predictable coordinates while neutralizing bidi formatting in code.
    sample = "".join("�" if unicodedata.category(c) == "Cf" or c == "\r" else c
                     for c in line[begin:end])
    left, right = ("…" if begin else ""), ("…" if end < len(line) else "")
    start = at - begin + len(left)
    return left + sample + right, [start, start + width]


def _pick_tree(reader, tip, parts, budget):
    oid = reader.root(tip)
    ancestors = set()
    for part in parts:
        if oid in ancestors:
            raise SearchUnavailable("unexpected tree cycle")
        ancestors.add(oid)
        for mode, name, target in reader.tree(oid):
            budget.clock()
            budget.state["entries"] += 1
            if budget.state["entries"] > MAX_ENTRIES:
                budget.state["entries"] = MAX_ENTRIES
                raise _Limit("entries")
            if name == part and mode == browse.TREE:
                oid = target
                break
        else:
            raise FileNotFoundError("search subtree not found")
    if oid in ancestors:
        raise SearchUnavailable("unexpected tree cycle")
    return oid, frozenset(ancestors)


def _scan_blob(reader, path, oid, spec, budget):
    data = reader.blob(oid)
    if data is None:
        budget.skipped["oversized"] += 1
        return
    if _lfs(data):
        budget.skipped["lfs"] += 1
        return
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        budget.skipped["binary"] += 1
        return
    if browse._TEXT_CONTROL.search(text):
        budget.skipped["binary"] += 1
        return
    if budget.state["text_bytes"] + len(data) > MAX_TEXT_BYTES:
        raise _Limit("text-bytes")
    budget.state["text_bytes"] += len(data)
    budget.state["text_files"] += 1
    for line_no, line in enumerate(text.split("\n"), 1):
        if line_no % 128 == 1:
            budget.clock()
        at = line.find(spec.query)
        if at >= 0:
            sample, span = _snippet(line, at, len(spec.query))
            budget.record(path, line_no, sample, span)


def _walk(reader, tree, path, ancestors, spec, budget):
    # At most MAX_ENTRIES queued child records and 64 directory ancestors.
    stack = [(browse.TREE, tree, path, None, ancestors, len(spec.parts))]
    while stack:
        budget.clock()
        mode, oid, parent, name, ancestors, depth = stack.pop()
        path = parent
        if name is not None:  # The selected tree itself is not a child entry.
            if budget.state["entries"] >= MAX_ENTRIES:
                raise _Limit("entries")
            budget.state["entries"] += 1
            try:
                segment = browse._display_name(name)
                path = parent + "/" + segment if parent else segment
                if depth > browse.MAX_DEPTH or len(path.encode("utf-8")) > browse.MAX_PATH_BYTES:
                    raise ValueError()
            except ValueError:
                budget.skipped["path_encoding"] += 1
                continue
        if mode == browse.TREE:
            if oid in ancestors:
                raise SearchUnavailable("unexpected tree cycle")
            parents = ancestors | {oid}
            rows = reader.tree(oid)
            room = max(0, min(MAX_ENTRIES - budget.state["entries"], MAX_ENTRIES - len(stack)))
            if len(rows) > room:
                budget.reason = "entries"
            stack.extend((entry, value, path, child, parents, depth + 1)
                         for entry, child, value in reversed(rows[:room]))
        elif mode in (b"100644", b"100755"):
            if spec.mode == "path":
                if spec.query in path:
                    budget.record(path)
            else:
                _scan_blob(reader, path, oid, spec, budget)
        else:
            raise SearchUnavailable("unsupported repository item")


def _guarded(service, slug, spec, authorize, budget, until):
    with _reader(service, slug, until, budget) as (reader, _):
        if reader.heads().get(spec.branch) != spec.expected_tip:
            raise SearchStale("branch tip changed")
        try:
            tree, ancestors = _pick_tree(reader, spec.expected_tip, spec.parts, budget)
            _walk(reader, tree, spec.path, ancestors, spec, budget)
        except _Limit as exc:
            budget.reason = str(exc)
        except (ValueError, OSError):
            if time.monotonic() >= budget.scan_until:
                budget.reason = "time"
            else:
                raise
        if time.monotonic() >= until:
            raise SearchUnavailable("could not revalidate pinned branch within the time limit")
        if reader.heads(fresh=True).get(spec.branch) != spec.expected_tip:
            raise SearchStale("branch tip changed")
        authorize()
        return budget.response(spec)


class SearchService:
    def __init__(self, service):
        self.service = service
        self.gate = SearchGate()

    def branch_choices(self, slug, authorize):
        if not auth.good_slug(slug):
            raise SearchError("invalid repository")
        authorize()
        try:
            with self.service.transaction(slug):
                authorize()
                with _reader(self.service, slug, time.monotonic() + VERIFY_SECONDS + 1.5) as (reader, branch_mode):
                    result = dict(heads=reader.heads(), large=branch_mode is not None, named=branch_mode is True)
                authorize()
                return result
        except (OSError, ValueError) as exc:
            if isinstance(exc, (FileNotFoundError, PermissionError, SearchError)):
                raise
            raise SearchUnavailable("could not verify repository branches") from None

    def search(self, slug, authorize, **keywords):
        spec = selection(slug, **keywords)
        authorize()
        with self.gate.reserve(slug), self.service.transaction(slug):
            authorize()
            until = time.monotonic() + WORK_SECONDS
            budget = _Budget(spec.limit, until - VERIFY_SECONDS)
            try:
                return _guarded(self.service, slug, spec, authorize, budget, until)
            except (OSError, ValueError) as exc:
                if isinstance(exc, (FileNotFoundError, PermissionError, SearchError)):
                    raise
                raise SearchUnavailable("could not verify selected repository snapshot") from None
