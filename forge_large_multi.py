"""One atomic loose branch update, or a pinned full-object Git export.

Opt-in only. Callers hold the same authenticated per-repository guard as the
original Large Git backend; the repo and quarantine are private to the service.
The standard bare SHA-1 repository format and its default `main` do not change.
"""
from collections import deque
from contextlib import ExitStack, contextmanager, nullcontext
import os
import stat
import time

import forge_large_graph as graph
import forge_large_objects as objects
import forge_refs as refs
import receive_pack as legacy

MAX_BRANCHES = 16
MAX_COMMON_CANDIDATES = 32
MAX_REF_ENTRIES = MAX_BRANCHES * (refs.MAX_BRANCH_COMPONENTS + 1)
GraphError = graph.GraphError
PublicationUncertain = graph.PublicationUncertain


def _snapshot(state, deadline):
    found, directories, locks = {}, set(), set()
    count = 0

    def scan(fd, parts=()):
        nonlocal count
        with os.scandir(fd) as values:
            for ent in values:
                graph._check_time(deadline)
                count += 1
                if count > MAX_REF_ENTRIES:
                    raise GraphError("Large Git ref namespace exceeds limit")
                name = "/".join((*parts, ent.name))
                if ent.name.endswith(".lock") and refs.good_branch(name[:-5]):
                    # Preserve a crash-left lock, but never trust a symlink,
                    # oversized leaf, another mount or a symbolic branch ref.
                    graph._little(fd, ent.name, state.mount, 41)
                    locks.add(name[:-5])
                    continue
                if not refs.good_branch(name):
                    raise GraphError("Invalid Large Git branch namespace")
                if ent.is_dir(follow_symlinks=False):
                    if len(parts) + 1 >= refs.MAX_BRANCH_COMPONENTS or len(name) + 2 > refs.MAX_BRANCH_BYTES:
                        raise GraphError("Large Git branch namespace exceeds depth/length limit")
                    directories.add(name)
                    with refs._dir(ent.name, at=fd, mount=state.mount) as (child, _):
                        scan(child, (*parts, ent.name))
                    continue
                if len(found) >= MAX_BRANCHES:
                    raise GraphError("Large Git branch count exceeds limit")
                try:
                    value, _ = refs._read_at(fd, ent.name, state.mount)
                except ValueError:
                    raise GraphError("Malformed Large Git branch reference") from None
                found[name] = value.decode("ascii")

    graph._check_time(deadline)
    scan(state.heads)
    if found and "main" not in found:
        raise GraphError("Large Git main reference is missing")
    return dict(sorted(found.items())), directories, locks


def heads(repo, *, deadline=None):
    """Snapshot the validated short-name map; empty means main is unborn."""
    deadline = graph._until(time.monotonic() + graph.MAX_SECONDS if deadline is None else deadline)
    try:
        with graph._repo(repo, multiref=True) as state:
            return _snapshot(state, deadline)[0]
    except OSError:
        raise GraphError("Large Git branch inventory is unavailable") from None


def _walk_union(roots, pick, deadline, *, cached=None, limits=None):
    limits = graph._classic_limits() if limits is None else limits
    cache = {} if cached is None else cached
    seen, active = {}, set()
    size = links = 0
    work = [(oid, b"commit", False) for oid in reversed(tuple(dict.fromkeys(roots)))]
    while work:
        graph._check_time(deadline)
        oid, kind, leaving = work.pop()
        if leaving:
            active.remove(oid)
            continue
        if oid in active:
            raise GraphError("Object graph contains a cycle")
        if oid in seen:
            if seen[oid].typ != kind:
                raise GraphError("Conflicting object graph types")
            continue
        graph._oid(oid)
        if len(seen) >= limits.graph_objects:
            raise GraphError("Reachable union object count exceeds limit")
        node = cache.get(oid)
        if node is None:
            source = pick(oid)
            if source is None:
                raise GraphError("Required graph object is not in this push or trusted history")
            node = graph._node(oid, kind, source, deadline, limits=limits)
        elif node.typ != kind:
            raise GraphError("Conflicting object graph types")
        size += node.size
        links += len(node.edges)
        if size > limits.graph_bytes or links > limits.graph_links:
            raise GraphError("Reachable union exceeds byte or link budget")
        seen[oid] = node
        active.add(oid)
        work.append((oid, kind, True))
        work.extend((child, expected, False) for child, expected in reversed(node.edges))
    return seen


def _namespace(branch, current, directories, locks, *, own_lock=False):
    if (branch in directories or refs.name_conflict(branch, current)
            or (not own_lock and branch in locks) or refs.name_conflict(branch, locks)):
        raise GraphError("Large Git branch namespace conflict or pending lock")
    if branch not in current and len(current) >= MAX_BRANCHES:
        raise GraphError("Large Git branch count exceeds limit")
    if branch != "main" and "main" not in current:
        raise GraphError("Create main before creating another Large Git branch")


def _present(state, branch, fd):
    # Reopen through the validated bare root and compare both the original
    # roots and the final namespace directory immediately before visibility.
    with refs._dir(state.path, mount=state.mount) as (root, _):
        if refs.identity(os.fstat(root)) != refs.identity(os.fstat(state.root)):
            raise GraphError("Large Git repository identity changed")
        with refs._dir("refs", at=root, mount=state.mount) as (rd, _):
            with refs._dir("heads", at=rd, mount=state.mount) as (hd, _):
                if refs.identity(os.fstat(hd)) != refs.identity(os.fstat(state.heads)):
                    raise GraphError("Large Git ref namespace changed")
    refs.check_parent_identity(state.path / "refs" / "heads", branch, fd)


@contextmanager
def _parent(state, branch, *, create=True):
    """Open or create the branch namespace only relative to the opened heads."""
    fd, made = state.heads, []
    parts = branch.split("/")
    with ExitStack() as stack:
        try:
            for component in parts[:-1]:
                parent, identity = fd, None
                if create:
                    try:
                        os.mkdir(component, 0o700, dir_fd=parent)
                    except FileExistsError:
                        pass
                    else:
                        identity = refs.identity(os.stat(component, dir_fd=parent, follow_symlinks=False))
                        made.append((parent, component, identity))
                fd, _ = stack.enter_context(refs._dir(component, at=parent, mount=state.mount))
                if identity is not None:
                    if refs.identity(os.fstat(fd)) != identity:
                        raise GraphError("Large Git ref namespace changed")
                    os.fsync(fd)
                    os.fsync(parent)
            yield fd, parts[-1]
        finally:
            # Successful publication makes our ancestors nonempty. On refusal
            # remove only empty directories proven created by this invocation.
            for parent, component, identity in reversed(made):
                try:
                    status = os.stat(component, dir_fd=parent, follow_symlinks=False)
                    if stat.S_ISDIR(status.st_mode) and refs.identity(status) == identity:
                        os.rmdir(component, dir_fd=parent)
                        os.fsync(parent)
                except OSError:
                    pass


def _same_heads(state, expected, deadline):
    graph._verify_limits(state)
    snapshot = _snapshot(state, deadline)
    if snapshot[0] != expected:
        raise GraphError("Large Git branch snapshot is stale")
    return snapshot


def _publish(state, branch, new, expected, deadline, authorize, *,
             before_publish=None, publication_guard=None):
    """Publish one ref with optional durable PR receipt and authorization guard."""
    current, directories, locks = _same_heads(state, expected, deadline)
    _namespace(branch, current, directories, locks)
    row = new.encode("ascii") + b"\n"
    with _parent(state, branch, create=branch not in expected) as (parent, name):
        lock = name + ".lock"
        fd = os.open(lock, graph._CREATE, 0o600, dir_fd=parent)
        owned = None
        try:
            with os.fdopen(fd, "wb") as target:
                owned = refs.identity(os.fstat(target.fileno()))
                if target.write(row) != len(row):
                    raise GraphError("Short Large Git ref write")
                target.flush()
                os.fsync(target.fileno())

            def check():
                current, directories, locks = _same_heads(state, expected, deadline)
                _namespace(branch, current, directories, locks, own_lock=True)
                with refs._leaf(parent, lock, state.mount) as (file, status):
                    if refs.identity(status) != owned or status.st_size != len(row) or os.read(file, 42) != row:
                        raise GraphError("Large Git branch lock changed")
                _present(state, branch, parent)
                graph._check_time(deadline)

            check()
            graph._allowed(authorize)
            if before_publish is not None:
                # The exact staged inode and its directory entry are durable
                # before the PR store records a receipt for this attempt.
                os.fsync(parent)
                before_publish(*owned)
            renamed = synced = False
            try:
                with publication_guard() if publication_guard is not None else nullcontext():
                    # In a PR this check, rename, and final fsync are inside
                    # the same SQLite transaction as the final live ACL test.
                    check()
                    os.replace(lock, name, src_dir_fd=parent, dst_dir_fd=parent)
                    renamed = True
                    owned = None
                    os.fsync(parent)
                    synced = True
            except Exception:
                if renamed:
                    raise PublicationUncertain("Branch advanced; ref durability could not be confirmed") from None
                raise
            if not renamed:
                raise GraphError("Branch ref was not published")
            if not synced:
                raise PublicationUncertain("Branch advanced; ref durability could not be confirmed")
        finally:
            graph._owned_unlink(parent, lock, owned)


def receive_branch(repo, branch, old, new, staged, *, deadline, authorize, expected_limits=None,
                   incoming_limit=None, publication_guard=None):
    """Create or fast-forward one named branch using only this repo's graph."""
    if not refs.good_branch(branch):
        raise GraphError("Invalid Large Git branch")
    graph._oid(old, unborn=True)
    graph._oid(new)
    if old == new:
        raise GraphError("Large Git branch update must advance")
    deadline = graph._until(deadline)
    try:
        with graph._repo(repo, multiref=True) as state:
            graph._verify_limits(state, expected_limits)
            incoming_limit = graph._incoming_limit(state, expected_limits, incoming_limit)
            current, directories, locks = _snapshot(state, deadline)
            if current.get(branch, graph.ZERO) != old:
                raise GraphError("Stale Large Git branch")
            _namespace(branch, current, directories, locks)
            disk, kept_bytes, kept_files = graph._inventory(state, deadline)
            sizes = graph._staged_objects(staged, deadline, incoming_limit=incoming_limit)

            prior = _walk_union(current.values(), disk.get, deadline, limits=state.limits)
            if state.limits.tags_enabled:
                from forge_large_tags import _assert_targets, _snapshot as tag_snapshot
                _assert_targets(tag_snapshot(state, deadline)[0], prior)
            selected = graph._walk(new, staged.get, deadline, cached=prior, limits=state.limits)
            if set(staged) - selected.keys():
                raise GraphError("Incoming object is outside the updated branch closure")
            if old != graph.ZERO and not graph._contains_ancestor(selected, new, old, deadline):
                raise GraphError("Large Git branch update is not a fast-forward")
            projected_heads = dict(current)
            projected_heads[branch] = new
            checked = prior | selected
            projected = _walk_union(projected_heads.values(), lambda _oid: None, deadline, cached=checked, limits=state.limits)
            preflight, _ = graph._pack(projected, deadline, state=state)
            preflight.close()

            additions = []
            for oid in staged:
                if oid in disk:
                    if not graph._same_object(staged[oid].path, disk[oid].path, deadline):
                        raise GraphError("Existing loose object differs from quarantined object")
                else:
                    additions.append(oid)
            extra = sum(sizes[oid] for oid in additions)
            if (kept_bytes + extra > state.limits.retained_bytes
                    or kept_files + len(additions) > state.limits.retained_files):
                raise GraphError("Retained object storage quota reached")
            graph._install_budget(state, additions, extra, incoming_limit)
            _same_heads(state, current, deadline)
            graph._allowed(authorize)
            for oid in additions:
                graph._check_time(deadline)
                graph._install(state, oid, staged[oid].path, sizes[oid], deadline)
            _publish(state, branch, new, current, deadline, authorize, publication_guard=publication_guard)
    except PermissionError:
        raise
    except (OSError, legacy.ReceiveError, legacy.Refused, objects.ObjectError):
        raise GraphError("Large Git branch publication refused") from None


def _export_inputs(expected_heads, wants, expected_tags):
    if type(expected_heads) is not dict or not 1 <= len(expected_heads) <= MAX_BRANCHES:
        raise GraphError("Invalid Large Git branch snapshot")
    expected = expected_heads.copy()
    for branch, oid in expected.items():
        if not refs.good_branch(branch):
            raise GraphError("Invalid Large Git branch")
        graph._oid(oid)

    tags, limit = None, MAX_BRANCHES
    if expected_tags is not None:
        from forge_large_tags import MAX_TAGS, MAX_WANTS, valid
        if type(expected_tags) is not dict or len(expected_tags) > MAX_TAGS:
            raise GraphError("Invalid Large Git tag snapshot")
        tags, limit = expected_tags.copy(), MAX_WANTS
        for name, oid in tags.items():
            if not valid(name):
                raise GraphError("Invalid Large Git tag")
            graph._oid(oid)

    if (type(wants) is not tuple or not 1 <= len(wants) <= limit
            or any(not isinstance(oid, str) for oid in wants) or len(set(wants)) != len(wants)):
        raise GraphError("Invalid Large Git wants")
    available = set(expected.values()) | (set(tags.values()) if tags is not None else set())
    if not set(wants) <= available:
        raise GraphError("Only currently advertised Large Git ref tips may be fetched")

    return expected, tags, available


def _commit_history(state, roots, deadline):
    # Early negotiation has no object spool and never scans blob contents.
    # Only native-parsed, hash-verified commit links reachable from the
    # advertised branch roots are eligible to certify a supplied have.
    from forge_large_browse import _commit

    walked, active = {}, set()
    links = 0
    work = [(oid, False) for oid in reversed(tuple(dict.fromkeys(roots)))]
    while work:
        graph._check_time(deadline)
        oid, leaving = work.pop()
        if leaving:
            active.remove(oid)
            continue
        if oid in active:
            raise GraphError("Large Git commit graph contains a cycle")
        if oid in walked:
            continue
        if len(walked) >= state.limits.graph_objects:
            raise GraphError("Large Git commit negotiation object limit")
        _, parents, _ = _commit(state, oid, deadline)
        if len(set(parents)) != len(parents):
            raise GraphError("Duplicate Large Git commit parent")
        links += len(parents) + 1  # Include this commit's implicit tree link.
        if links > state.limits.graph_links:
            raise GraphError("Large Git commit negotiation link limit")
        walked[oid] = parents
        active.add(oid)
        work.append((oid, True))
        work.extend((parent, False) for parent in reversed(parents))
    return walked


def _rank_haves(haves, wants, commits, deadline):
    # Rank by the closest ancestor of a wanted commit that the offered have
    # already contains. A sibling may contain a newer common ancestor than an
    # offered old tag. Both walks are bounded by the checked commit graph.
    client_order = {}
    for oid in haves:
        graph._check_time(deadline)
        if oid in commits:
            client_order.setdefault(oid, len(client_order))
    if not client_order:
        return ()

    distance = dict.fromkeys(wants, 0)
    todo = deque(distance)
    while todo:
        graph._check_time(deadline)
        oid = todo.popleft()
        for parent in commits[oid]:
            if parent not in distance:
                distance[parent] = distance[oid] + 1
                todo.append(parent)

    # Propagate each closest-wanted distance to its children once, so the
    # rank of every have reflects its entire history, not just its own OID.
    missing = len(commits) + 1
    best = {oid: distance.get(oid, missing) for oid in commits}
    remaining = {oid: len(parents) for oid, parents in commits.items()}
    children = {oid: [] for oid in commits}
    for child, parents in commits.items():
        graph._check_time(deadline)
        for parent in parents:
            children[parent].append(child)
    ready = deque(oid for oid, count in remaining.items() if not count)
    checked = 0
    while ready:
        graph._check_time(deadline)
        oid = ready.popleft()
        checked += 1
        for child in children[oid]:
            if best[child] > best[oid]:
                best[child] = best[oid]
            remaining[child] -= 1
            if remaining[child] == 0:
                ready.append(child)
    if checked != len(commits):
        raise GraphError("Large Git commit graph contains a cycle")
    # Retain a fixed-size set even when a client offers its complete history.
    return tuple(sorted(client_order, key=lambda oid: (best[oid], client_order[oid]))[:MAX_COMMON_CANDIDATES])


def _weighted_common(prior, wanted, candidates, deadline):
    # Visit the already validated object DAG once. A bit is propagated only
    # along real Git links from its offered commit. This scores at most 32
    # candidate closures without allocating or walking a graph per have.
    incoming = dict.fromkeys(prior, 0)
    for node in prior.values():
        graph._check_time(deadline)
        for oid, _kind in node.edges:
            incoming[oid] += 1

    membership = dict.fromkeys(prior, 0)
    for i, oid in enumerate(candidates):
        membership[oid] = 1 << i
    shared_bytes = [0] * len(candidates)
    shared_objects = [0] * len(candidates)
    ready = deque(oid for oid, count in incoming.items() if not count)
    visited = 0
    while ready:
        graph._check_time(deadline)
        oid = ready.popleft()
        node = prior[oid]
        mask = membership[oid]
        visited += 1
        if oid in wanted:
            bits = mask
            while bits:
                bit = bits & -bits
                i = bit.bit_length() - 1
                shared_bytes[i] += node.size
                shared_objects[i] += 1
                bits ^= bit
        for child, _kind in node.edges:
            membership[child] |= mask
            incoming[child] -= 1
            if incoming[child] == 0:
                ready.append(child)
    if visited != len(prior):
        raise GraphError("Large Git object graph contains a cycle")

    best = max(range(len(candidates)), key=lambda i: (shared_bytes[i], shared_objects[i], -i))
    acknowledged = 1 << best
    remaining = {oid: node for oid, node in wanted.items() if not membership[oid] & acknowledged}
    return (candidates[best],), remaining


def export_incremental_wants(repo, expected_heads, wants, haves, *, deadline,
                             expected_limits=None, expected_tags=None, negotiation_only=False):
    """Return (owned PACK or None, bytes, tuple of zero or one certified ACK).

    Caller holds the exact authorized repo guard. Wants must name current,
    advertised branch/tag commits. A have is eligible only as a verified
    commit in the current repository's reachable history, not because an
    object of that name happens to be retained on disk. A final transport
    must emit the returned ACK before sending the corresponding PACK: only
    the closure of this one common commit may be assumed to already exist at
    the receiver. An early negotiation rechecks refs and returns no PACK.
    """
    from smart_http import MAX_HAVES

    if type(negotiation_only) is not bool or type(haves) is not tuple or len(haves) > MAX_HAVES:
        raise GraphError("Invalid Large Git haves")
    for oid in haves:
        graph._oid(oid)
    expected, tags, available = _export_inputs(expected_heads, wants, expected_tags)
    deadline = graph._until(deadline)

    try:
        with graph._repo(repo, multiref=True) as state:
            graph._verify_limits(state, expected_limits)
            if state.limits.tags_enabled != (tags is not None):
                raise GraphError("Large Git tag profile changed; fetch again")

            def pinned():
                _same_heads(state, expected, deadline)
                if tags is not None:
                    from forge_large_tags import _same_tags
                    _same_tags(state, tags, deadline)

            pinned()
            if negotiation_only:
                commits = _commit_history(state, expected.values(), deadline)
                if not available <= commits.keys():
                    raise GraphError("Advertised commit is outside the current branch history")
                common = _rank_haves(haves, wants, commits, deadline)[:1]
                pinned()
                return None, 0, common

            disk, _, _ = graph._inventory(state, deadline)
            prior = _walk_union(expected.values(), disk.get, deadline, limits=state.limits)
            if tags is not None:
                from forge_large_tags import _assert_targets
                _assert_targets(tags, prior)
            wanted = (prior if set(wants) == available else
                      _walk_union(wants, lambda _oid: None, deadline, cached=prior, limits=state.limits))
            common, remaining = (), wanted
            if haves:
                commits = {oid: node.parents for oid, node in prior.items() if node.typ == b"commit"}
                offered = _rank_haves(haves, wants, commits, deadline)
                if offered:
                    common, remaining = _weighted_common(prior, wanted, offered, deadline)
            file, size = graph._pack(remaining, deadline, state=state)
            try:
                pinned()
            except BaseException:
                file.close()
                raise
            return file, size, common
    except GraphError:
        raise
    except (OSError, ValueError):
        raise GraphError("Large Git ref export refused") from None


def export_wants(repo, expected_heads, wants, *, deadline, expected_limits=None, expected_tags=None):
    """Legacy full-object export of advertised branch/tag commit roots."""
    file, size, _ = export_incremental_wants(repo, expected_heads, wants, (), deadline=deadline,
                                            expected_limits=expected_limits, expected_tags=expected_tags)
    return file, size
