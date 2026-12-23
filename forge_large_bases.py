"""Scoped same-repository loose bases for opt-in Large Git REF_DELTA.

Caller supplies the *trusted* repository path and holds the normal Forge
repo guard through staging and publication. Neither this context nor its
lookup callback admits a path, other repository, alternate or quarantined OID.
Return values are temporary input-only Object records, never staged members.
"""
from contextlib import ExitStack, contextmanager
import os

import forge_large_graph as graph
import forge_large_multi as multi
import forge_large_objects as full
import forge_refs as refs
import receive_pack as legacy

MAX_EXTERNAL_BASES = 16
MAX_EXTERNAL_BYTES = 64 * full.MIB
MAX_LOOKUPS = full.MAX_OBJECTS


class BaseError(graph.GraphError):
    """Trusted reachability, binding or external base budget was not satisfied."""


class _Denied(PermissionError):
    """Scoped authorization denial, not an operating-system file error."""


def _grant(authorize):
    try:
        graph._allowed(authorize)
    except PermissionError:
        raise _Denied("Trusted Git base authorization denied") from None


def _heads(state, branches, deadline):
    graph._check_time(deadline)
    if branches:
        return multi._snapshot(state, deadline)[0]
    tip = graph._tip(state)
    return {"main": tip} if tip else {}


def _directories(state):
    return tuple(refs.identity(os.fstat(fd)) for fd in (state.root, state.objects, state.heads))


def _witness(state, oid, compressed, deadline):
    # The only filesystem name lookup derived from the request is strictly
    # inside the verified two-level loose object layout, after graph membership.
    graph._check_time(deadline)
    with refs._dir(oid[:2], at=state.objects, mount=state.mount) as (fan, _):
        with refs._leaf(fan, oid[2:], state.mount) as (_, info):
            if info.st_mode & 0o222 or info.st_size != compressed:
                raise BaseError("Verified Git base is not immutable")
            return (refs.identity(os.fstat(fan)), refs.identity(info), info.st_mode,
                    info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class _Scope:
    def __init__(self, state, branches, deadline, authorize):
        self.state, self.branches, self.deadline, self.authorize = state, branches, deadline, authorize
        self.roots = _directories(state)
        self.pinned = _heads(state, branches, deadline)
        self.nodes = None
        self.witnesses = {}
        self.used, self.used_bytes, self.calls = set(), 0, 0
        self.closed = False

    def _checked_snap(self):
        # Re-open the current canonical repo layout, not merely the retained
        # directory descriptors. Replacing the path, a nested mount, changing
        # config or replacing a refs namespace must never validate stale data.
        with graph._repo(self.state.path, multiref=self.branches) as live:
            if (live.mount != self.state.mount or live.limits != self.state.limits
                    or _directories(live) != self.roots
                    or _heads(live, self.branches, self.deadline) != self.pinned):
                raise BaseError("Trusted Git base snapshot changed")

    def _graph(self):
        self._checked_snap()
        if not self.pinned:
            self.nodes = {}
            return
        disk, _, _ = graph._inventory(self.state, self.deadline)

        def pick(oid):
            source = disk.get(oid)
            if source is not None:
                self.witnesses[oid] = (source.size, _witness(self.state, oid, source.size, self.deadline))
            return source

        if self.branches:
            nodes = multi._walk_union(self.pinned.values(), pick, self.deadline, limits=self.state.limits)
        else:
            nodes = graph._walk(self.pinned["main"], pick, self.deadline, limits=self.state.limits)
        self.nodes = nodes

    def lookup(self, oid):
        if self.closed:
            raise BaseError("Trusted Git base scope is closed")
        try:
            _grant(self.authorize)
            graph._check_time(self.deadline)
            graph._oid(oid)
            if self.calls >= MAX_LOOKUPS:
                raise BaseError("Trusted Git base lookup budget exceeded")
            self.calls += 1
            if self.nodes is None:
                self._graph()
            node = self.nodes.get(oid)
            # Even absence is returned only while the same grant and snapshot
            # remain live. Unknown and retained-but-unreachable OIDs are alike.
            self._checked_snap()
            if node is None:
                _grant(self.authorize)
                return None
            compressed, original = self.witnesses[oid]
            if original != _witness(self.state, oid, compressed, self.deadline):
                raise BaseError("Verified Git base changed")
            _grant(self.authorize)
            graph._check_time(self.deadline)
            if oid not in self.used:
                if len(self.used) >= MAX_EXTERNAL_BASES or self.used_bytes + node.size > MAX_EXTERNAL_BYTES:
                    raise BaseError("Trusted Git external base budget exceeded")
                self.used.add(oid)
                self.used_bytes += node.size
            path = self.state.path / "objects" / oid[:2] / oid[2:]
            # CRC is a property of PACK member bytes, not this loose base.
            # It is never inserted in stage_pack's incoming object mapping.
            return full.Object(oid, node.typ, node.size, path, 0)
        except (BaseError, _Denied):
            self.closed = True
            raise
        except (OSError, graph.GraphError, legacy.ReceiveError, legacy.Refused, full.ObjectError):
            self.closed = True
            raise BaseError("Trusted Git base lookup refused") from None


@contextmanager
def verified_bases(repo, *, branches: bool, deadline, authorize, expected_limits=None):
    """Pin one authorized repo snapshot and yield a lazy exact-OID lookup.

    The resolver walks the checked reachable closure once, on demand, and
    validates authorization, current refs, layout and the selected immutable
    loose file before returning it. Invalid or stale scopes never resume.
    """
    if type(branches) is not bool or not callable(authorize):
        raise BaseError("Invalid trusted Git base scope")
    deadline = graph._until(deadline)
    _grant(authorize)
    with ExitStack() as stack:
        try:
            state = stack.enter_context(graph._repo(repo, multiref=branches))
            graph._verify_limits(state, expected_limits)
            scope = _Scope(state, branches, deadline, authorize)
        except (OSError, graph.GraphError):
            raise BaseError("Trusted Git base scope unavailable") from None
        # Do not translate exceptions from the caller (e.g. invalid delta
        # program or publication failure) into base resolution errors.
        try:
            yield scope.lookup
        finally:
            scope.closed = True
