"""Named-branch receive policy for Forge only.

Keep the v0.7 Rattle validators, quarantine, and atomic ref publication.
The caller holds the per-repository guard from ref snapshot through publication.
"""
import time
import subprocess
from contextlib import closing

import forge_export

import forge_refs
import receive_pack as v07
import smart_http

MAIN = "main"
MAX_BRANCHES = smart_http.MAX_BRANCHES
PREFIX = b"refs/heads/"
CAPS = b"report-status no-thin ofs-delta object-format=sha1"
READ_SECONDS = 15


def good_branch(branch):
    return forge_refs.good_branch(branch)


def advertise(refs):
    """Advertise exactly the branch tips which may supply shared objects."""
    rows = [(value.encode("ascii"), PREFIX + name.encode("ascii"))
            for name, value in sorted(refs.items())]
    if not rows:
        rows.append((v07.ZERO, b"capabilities^{}"))
    return b"".join(v07.pkt(value + b" " + ref + (b"\0" + CAPS if i == 0 else b"") + b"\n")
                    for i, (value, ref) in enumerate(rows)) + smart_http.FLUSH


def _append(out, typ, body):
    prefix = typ + b" " + str(len(body)).encode("ascii") + b"\0"
    size = len(prefix) + len(body)
    if len(out) + 4 + size > forge_export.GRAPH_BYTES:
        raise v07.Refused("repository exceeds clone export budget")
    out.extend(size.to_bytes(4, "big"))
    out.extend(prefix)
    out.extend(body)


class _NamedReceive(v07.ReceivePack):
    """Retarget legacy publication, without letting the wire retarget HEAD."""
    def __init__(self, base, branch, refs):
        if not good_branch(branch):
            raise ValueError("Invalid branch")
        # Validate the actual dedicated layout, including symbolic HEAD=main,
        # before assigning the independently validated update target.
        super().__init__(base.repo, base.index_pack, base.read_pack, base.loose, branch=MAIN)
        self.branch = branch
        self.ref = PREFIX + branch.encode("ascii")
        self.tip = self.refs / branch
        self._roots = set(value.encode("ascii") for value in refs.values())
        # If every advertised tip equals the updated ref's previous commit,
        # a *validated* fast-forward necessarily preserves every old reachable
        # object. The v0.7 target export is then the complete new clone union.
        # Avoid materializing a second copy, but keep the old graph's byte,
        # object/type, link and timeout accounting and the native target writer.
        self._single_closure = not self._roots or (
            branch in refs and self._roots == {refs[branch].encode("ascii")})
        self._prior = None
        self._candidate = None

    def _export_buffer(self):
        return forge_export.Spool()

    def _graph_limit(self):
        return forge_export.GRAPH_BYTES

    def _verify_export(self, export, count, deadline):
        try:
            export.native(self.loose, count, deadline)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            raise v07.Refused("Forge native clone validation unavailable") from exc

    def close(self):
        if self._prior is not None and self._prior[1] is not None:
            self._prior[1].close()

    def _split_request(self, request):
        return v07.split_request(request, view_payload=True, ref_validator=forge_refs.good_wire_branch)

    def _ref_parent(self, *, create=False):
        return forge_refs.parent(self.refs, self.branch, create=create, repo=self.repo)

    def _assert_ref_parent(self, fd):
        forge_refs.check_parent_identity(self.refs, self.branch, fd)

    def _current(self):
        found = forge_refs.read_loose(self.refs, self.branch)
        if found is not None:
            return found[0]
        # The native packed-ref parser still permits only flat branch names.
        return self._packed_current() if "/" not in self.branch else v07.ZERO

    def _trusted(self, named_packs, deadline):
        """One bounded, typed walk over all already advertised branches."""
        if self._prior is not None:
            return self._prior
        seen = {}
        work = [(oid, b"commit") for oid in self._roots]
        export = None if self._single_closure else forge_export.Spool()
        try:
            total_bytes = 5
            while work:
                oid, expected = work.pop()
                if time.monotonic() > deadline:
                    raise v07.Refused("repository graph work limit")
                if oid in seen:
                    if seen[oid] != expected:
                        raise v07.Refused("object references have conflicting types")
                    continue
                if len(seen) >= v07.MAX_OBJECTS:
                    raise v07.Refused("repository object budget exceeded")
                typ, body = super()._object(oid, named_packs, deadline)
                if typ != expected:
                    raise v07.Refused("object has wrong type")
                if export is None:
                    total_bytes += 4 + len(typ) + 1 + len(str(len(body))) + 1 + len(body)
                    if total_bytes > forge_export.GRAPH_BYTES:
                        raise v07.Refused("repository exceeds clone export budget")
                else:
                    _append(export, typ, body)
                seen[oid] = typ
                links = self._links(typ, body, deadline)
                if len(links) + len(work) > v07.MAX_OBJECTS * 2:
                    raise v07.Refused("repository graph link budget exceeded")
                work.extend(links)
        except BaseException:
            if export is not None:
                export.close()
            raise
        self._prior = (seen.keys(), export)
        return self._prior

    def _object(self, oid, named_packs, deadline, *, allow_loose=True):
        typ, body = super()._object(oid, named_packs, deadline, allow_loose=allow_loose)
        if self._candidate is not None and oid not in self._prior[0] and oid not in self._candidate:
            if len(self._prior[0]) + len(self._candidate) >= v07.MAX_OBJECTS:
                raise v07.Refused("repository object budget exceeded")
            self._candidate.add(oid)
            _append(self._prior[1], typ, body)
        return typ, body

    def _graph(self, old, new, incoming, named_packs, deadline, *,
               trusted=None, stage_pair=None, validate_export=True, collect_loose=False):
        prior, export = self._trusted(named_packs, deadline)
        if not validate_export:
            # The legacy first graph pass populates its trust set. Our trust
            # set covers all advertised refs, not only the target's old tip.
            if new not in prior:
                raise v07.Refused("old tip is not advertised")
            return prior, None
        if self._single_closure:
            return super()._graph(old,new,incoming,named_packs,deadline,trusted=prior,
                                  stage_pair=stage_pair,validate_export=True,collect_loose=collect_loose)
        self._candidate = set()
        try:
            # Retain exact v0.7 validation of ancestry, payload membership,
            # candidate object kinds, and native exportability of the target.
            # An FF update preserves the old target's entire closure. Thus
            # prior + newly discovered unique objects is the new union.
            seen, staged = super()._graph(old, new, incoming, named_packs, deadline, trusted=prior,
                                          stage_pair=stage_pair, validate_export=True,
                                          collect_loose=collect_loose)
            count = len(prior) + len(self._candidate)
            if len(seen) != count:
                # A normal clone asks for all advertised tips. If they span
                # more than this target's closure, validate the actual union
                # with the same capped native writer before any rename.
                self._verify_export(export, count, deadline)
            return seen, staged
        finally:
            self._candidate = None


def receive(base, refs, request):
    old, new, ref, _ = v07.split_request(request, view_payload=True, ref_validator=forge_refs.good_wire_branch)
    branch = ref[len(PREFIX):].decode("ascii")  # split_request already checks the exact prefix.
    if not good_branch(branch):
        return v07.report(ref, b"branch name not permitted")
    if new == v07.ZERO:
        return v07.report(ref, b"deletion not permitted")
    if branch != MAIN and MAIN not in refs:
        return v07.report(ref, b"push main first")
    if forge_refs.name_conflict(branch, refs):
        return v07.report(ref, b"branch namespace conflicts with existing branch")
    if branch not in refs and len(refs) >= MAX_BRANCHES:
        return v07.report(ref, b"branch limit reached")
    if refs.get(branch, v07.ZERO.decode("ascii")).encode("ascii") != old:
        return v07.report(ref, b"stale branch reference")
    with closing(_NamedReceive(base, branch, refs)) as updater:
        return updater.receive(request)


def create_from(base, refs, new, source):
    """Publish a new ref at the current, already-advertised source commit."""
    if not good_branch(new) or not good_branch(source):
        raise ValueError("Invalid branch")
    if new in refs or forge_refs.name_conflict(new, refs):
        raise FileExistsError("Branch name or its namespace already exists")
    if source not in refs:
        raise FileNotFoundError("Source branch not found")
    if MAIN not in refs:
        raise ValueError("Push main first")
    if len(refs) >= MAX_BRANCHES:
        raise ValueError("Branch limit reached")
    with closing(_NamedReceive(base, new, refs)) as updater:
        deadline = time.monotonic() + READ_SECONDS
        packs, _ = updater._known_packs(deadline)
        prior, _ = updater._trusted(packs, deadline)
        target = refs[source].encode("ascii")
        if target not in prior:
            raise ValueError("Source branch not readable")
        updater._publish(v07.ZERO, target, None, None, (), deadline)
        return refs[source]
