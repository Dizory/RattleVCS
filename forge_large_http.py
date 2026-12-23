"""Authenticated loopback Smart HTTP adapter for explicitly enabled Large Git.

No system Git, no arbitrary ref/OID requests, one private disk-spooled transfer
at a time. This adapter does not authorize users by itself: its caller does the
initial scoped credential check and supplies live per-operation callbacks.
"""

from contextlib import ExitStack
import errno
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import zlib

import forge_refs
import receive_pack
import smart_http

MIB = 1024 * 1024
MAX_PACK_BYTES = 40 * MIB
MAX_REQUEST_BYTES = MAX_PACK_BYTES + 4096
MAX_CHUNKS = 65536
MAX_PREFIX_BYTES = 2052
BLOCK_BYTES = 128 * 1024
FREE_FLOOR_BYTES = 64 * MIB
# This is the space required to accept an anonymous input spool, not a promise
# about subsequent canonical storage. The graph/object layers own their quotas.
READ_SECONDS = 180
WRITE_SECONDS = 180
EXTENDED_WRITE_SECONDS = 360
WORK_SECONDS = 90
IDLE_SECONDS = 12
REF = b"refs/heads/main"
ZERO = receive_pack.ZERO
VALID_CHUNK = re.compile(rb"[0-9A-Fa-f]{1,8}", re.ASCII)
CLENGTH = re.compile(r"[0-9]{1,9}", re.ASCII)
ENDPOINTS = {(method, suffix): service for service in (smart_http.RECEIVE, smart_http.UPLOAD)
             for method, suffix in (("GET", "/info/refs?service=" + service), ("POST", "/" + service))}


class RequestError(ValueError):
    """Client framing failure with a public, fixed HTTP status."""

    def __init__(self, status=400):
        self.status = status
        super().__init__("Invalid Git request framing")


class SpaceError(OSError):
    pass


def _check(reauthorize):
    verdict = reauthorize()
    if verdict is not True and verdict is not None:
        raise PermissionError("Git authorization no longer valid")


def _header(headers, name):
    return headers.get_all(name, [])


def _framing(handler, limit, *, upload_control=False):
    fields = handler.headers
    lengths = _header(fields, "Content-Length")
    codings = _header(fields, "Transfer-Encoding")
    encodings = _header(fields, "Content-Encoding")
    expectations = _header(fields, "Expect")
    allowed_codings = ("identity", "gzip") if upload_control else ("identity",)
    if len(encodings) > 1 or (encodings and encodings[0].lower() not in allowed_codings):
        raise RequestError(415)
    if expectations and (len(expectations) != 1 or expectations[0].lower() != "100-continue"):
        raise RequestError(417)
    if _header(fields, "Trailer"):
        raise RequestError()
    if codings:
        if lengths or len(codings) != 1 or codings[0].lower() != "chunked":
            raise RequestError()
        return None, bool(expectations)
    if len(lengths) != 1 or CLENGTH.fullmatch(lengths[0]) is None:
        raise RequestError()
    size = int(lengths[0])
    if size > limit:
        raise RequestError(413)
    if size < 1:
        raise RequestError()
    return size, bool(expectations)


class _Body:
    __slots__ = ("handler", "deadline")

    def __init__(self, handler, deadline):
        self.handler, self.deadline = handler, deadline

    def read(self, size):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise RequestError(408)
        self.handler.connection.settimeout(min(IDLE_SECONDS, left))
        try:
            block = self.handler.rfile.read1(size)
        except TimeoutError:
            raise RequestError(408) from None
        except OSError:
            raise RequestError() from None
        if not block:
            raise RequestError()
        return block

    def exact(self, count):
        parts = bytearray()
        while len(parts) < count:
            parts.extend(self.read(count - len(parts)))
        return bytes(parts)

    def chunk_size(self):
        # Read at most 8 hexadecimal bytes and the CRLF, measuring the
        # whole-request deadline even across a slowly delivered size line.
        line = bytearray()
        for _ in range(9):
            b = self.exact(1)
            if b == b"\r":
                if self.exact(1) != b"\n" or VALID_CHUNK.fullmatch(line) is None:
                    raise RequestError()
                return int(line, 16)
            if b not in b"0123456789ABCDEFabcdef":
                raise RequestError()
            line.extend(b)
        raise RequestError()

    def into(self, dest, length):
        remaining = length
        while remaining:
            block = self.read(min(remaining, BLOCK_BYTES))
            if dest.write(block) != len(block):
                raise OSError("Git spool write incomplete")
            remaining -= len(block)


def copy_request(handler, dest, limit, deadline, *, upload_control=False):
    """Stream one HTTP body to dest.write(bytes); return decoded byte count.

    Accept exactly one Content-Length or plain chunked (no trailers/extensions).
    The caller must enforce MIME type, live authorization and any disk/memory
    reservation before copying. If it defers Expect handling here, this is the
    only place it may send the 100 response; never auto-ack in the handler.
    """
    size, expect = _framing(handler, limit, upload_control=upload_control)
    body = _Body(handler, deadline)
    try:
        if deadline <= time.monotonic():
            raise RequestError(408)
        if expect:
            handler.send_response_only(100)
            handler.end_headers()
        if size is not None:
            body.into(dest, size)
            return size
        total = 0
        for index in range(MAX_CHUNKS + 1):
            count = body.chunk_size()
            if not count:
                if body.exact(2) != b"\r\n" or not total:
                    raise RequestError()
                return total
            if count > limit - total:
                raise RequestError(413)
            if index == MAX_CHUNKS:
                raise RequestError(413)
            body.into(dest, count)
            if body.exact(2) != b"\r\n":
                raise RequestError()
            total += count
        raise RequestError()
    finally:
        try:
            handler.connection.settimeout(IDLE_SECONDS)
        except OSError:
            pass


def _reserve(path, needed, *, inodes=0):
    usage = os.statvfs(path)
    block = usage.f_frsize or usage.f_bsize
    if inodes and usage.f_favail < inodes:
        raise SpaceError(errno.ENOSPC, "Git transfer inode budget")
    # Logical bytes plus a block per possible new inode. Other writers can
    # still consume shared free space after this admission check.
    if block <= 0 or usage.f_bavail * block < FREE_FLOOR_BYTES + needed + inodes * block:
        raise SpaceError(errno.ENOSPC, "Git transfer space budget")


class _PackSpool:
    """Store only PACK bytes; the small command prefix never hits the file."""

    def __init__(self, file, repo):
        self.file, self.repo = file, repo
        self.prefix = bytearray()
        self.want = 4
        self.size = 0
        self.next_space_check = MIB

    def write(self, data):
        with memoryview(data) as view:
            cursor = 0
            while len(self.prefix) < self.want and cursor < len(view):
                used = min(self.want - len(self.prefix), len(view) - cursor)
                self.prefix.extend(view[cursor:cursor + used])
                cursor += used
                if len(self.prefix) == 4 and self.want == 4 and self.prefix != smart_http.FLUSH:
                    if not receive_pack.HEX4.fullmatch(self.prefix):
                        raise RequestError()
                    command_len = int(self.prefix, 16)
                    if not 5 <= command_len <= MAX_PREFIX_BYTES - 4:
                        raise RequestError()
                    self.want = command_len + 4
            if cursor < len(view):
                if self.prefix == smart_http.FLUSH:
                    raise RequestError()
                size = self.size + len(view) - cursor
                if size > MAX_PACK_BYTES:
                    raise RequestError(413)
                if self.next_space_check <= size:
                    _reserve(self.repo, len(view) - cursor)
                    self.next_space_check = size + MIB
                if self.file.write(view[cursor:]) != len(view) - cursor:
                    raise OSError("Git spool write incomplete")
                self.size = size
        return len(data)

    def commit(self):
        if len(self.prefix) != self.want:
            raise RequestError()
        self.file.flush()
        self.file.seek(0)
        return bytes(self.prefix), self.size


def _mime(service, kind):
    return "application/x-" + service + "-" + kind


def _transport_limits(handler, repo, branches):
    from forge_large_graph import profile_limits
    limits = profile_limits(repo, multiref=branches)
    if getattr(limits, "tags_enabled", False) and not (
            branches and getattr(getattr(handler, "server", None), "large_tags_enabled", False)):
        raise ValueError("Large Git tags are disabled")
    return limits


def _multi_snapshot(heads, tags=None):
    # The per-repo graph accessor returns only verified names; check the wire
    # boundary too. HEAD is always the canonical main, never another branch.
    if not isinstance(heads, dict) or len(heads) > smart_http.MAX_WANTS or (heads and "main" not in heads):
        raise ValueError("Invalid Large Git branch inventory")
    rows = []
    for name, value in heads.items():
        if not forge_refs.good_branch(name) or not isinstance(value, str) or not value.isascii():
            raise ValueError("Invalid Large Git branch inventory")
        rows.append((forge_refs.PREFIX + name.encode("ascii"), smart_http.oid(value.encode("ascii"))))
    if tags is not None:
        from forge_large_tags import MAX_TAGS, MAX_WANTS, PREFIX, valid
        if (not isinstance(tags, dict) or len(tags) > MAX_TAGS or len(heads) + len(tags) > MAX_WANTS
                or tags and not heads):
            raise ValueError("Invalid Large Git tag inventory")
        for name, value in tags.items():
            if not valid(name) or not isinstance(value, str) or not value.isascii():
                raise ValueError("Invalid Large Git tag inventory")
            rows.append((PREFIX + name.encode("ascii"), smart_http.oid(value.encode("ascii"))))
    return smart_http.Snapshot(tuple(sorted(rows)), (REF, heads["main"]) if heads else None)


class _NegotiatingSnapshot(smart_http.Snapshot):
    def capabilities(self):
        return super().capabilities() + (b"multi_ack_detailed",)

def _advertisement(service, tip, version_one, *, deltas=False, heads=None, thin=False, tags=None, negotiate=False):
    if thin and not deltas:raise ValueError("Thin packs require supported delta processing")
    if heads is not None:
        snapshot = _multi_snapshot(heads, tags)
    else:
        rows = ((REF, tip),) if tip is not None else ()
        snapshot = smart_http.Snapshot(rows, rows[0] if rows else None)
    if service == smart_http.UPLOAD:
        if negotiate and heads is not None:
            snapshot = _NegotiatingSnapshot(snapshot.refs, snapshot.head)
        refs = snapshot.advertisement(version_one)
    else:
        caps = b"report-status" + (b"" if thin else b" no-thin") + b" object-format=sha1" + (b" ofs-delta" if deltas else b"")
        refs = bytearray()
        for i, (name, value) in enumerate(snapshot.refs or ((b"capabilities^{}", ZERO.decode("ascii")),)):
            row = value.encode("ascii") + b" " + name
            if i == 0:
                row += b"\0" + caps
            refs.extend(receive_pack.pkt(row + b"\n"))
        refs = bytes(refs) + smart_http.FLUSH
    return (smart_http.pkt(("# service=" + service + "\n").encode("ascii")), smart_http.FLUSH, refs)


def _response(handler, service, content):
    return handler.reply(200, content, _mime(service, "result"))


def _git_error(handler, service, detail):
    return _response(handler, service, smart_http.pkt(b"ERR " + detail + b"\n"))


def _send_pack(handler, pack, size, *, write_seconds=None, negotiation=None):
    if negotiation is None:
        prefix = smart_http.pkt(b"NAK\n")
    else:
        import forge_large_negotiate
        prefix = forge_large_negotiate.prefix(negotiation)
    handler.close_connection = True
    deadline = time.monotonic() + (WRITE_SECONDS if write_seconds is None else write_seconds)
    try:
        handler.connection.settimeout(IDLE_SECONDS)
        handler.send_response(200)
        for key, value in (("Content-Type", _mime(smart_http.UPLOAD, "result")),
                           ("Content-Length", str(len(prefix) + size)), ("Connection", "close"),
                           ("Cache-Control", "private, no-store"), ("X-Content-Type-Options", "nosniff"),
                           ("X-Accel-Buffering", "no")):
            handler.send_header(key, value)
        handler.end_headers()
        handler.wfile.write(prefix)
        remaining = size
        while remaining:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            data = pack.read(min(remaining, BLOCK_BYTES))
            if not data:
                return
            handler.connection.settimeout(min(IDLE_SECONDS, left))
            handler.wfile.write(data)
            remaining -= len(data)
    except OSError:
        # Headers may already be sent. A truncated fixed-length response fails
        # on the Git client; never append a second response or declare success.
        return


def _pack_shape(file, size, limit):
    if type(size) is not int or not 32 <= size <= limit:
        return False
    data = os.fstat(file.fileno())
    if (not stat.S_ISREG(data.st_mode) or data.st_uid != os.geteuid()
            or data.st_mode & 0o077 or data.st_size != size):
        return False
    file.seek(0)
    magic = file.read(4)
    file.seek(0)
    return magic == b"PACK"


def _upload_control(handler):
    """Stock Git may compress its small pkt-line negotiation. Not a Git PACK.

    Limit both the HTTP body and the decompressed bytes, accept only one
    complete gzip member and never change the receive-pack framing rules.
    """
    import io
    cap=smart_http.MAX_UPLOAD_REQUEST
    with io.BytesIO() as data:
        copy_request(handler,data,cap,time.monotonic()+READ_SECONDS,upload_control=True)
        wire=data.getvalue()
    if [v.lower() for v in _header(handler.headers,"Content-Encoding")] != ["gzip"]:
        return wire
    try:
        stream=zlib.decompressobj(16+zlib.MAX_WBITS)
        decoded=stream.decompress(wire,cap+1)
    except zlib.error:
        raise RequestError(400) from None
    if len(decoded)>cap or stream.unconsumed_tail:raise RequestError(413)
    if not stream.eof or stream.unused_data or not decoded:raise RequestError(400)
    return decoded


def _upload(handler, repo, guard, reauthorize, *, branches=False):
    import io
    from forge_large_graph import export, tip
    if branches:
        import forge_large_multi as multi

    request = _upload_control(handler)
    incremental = branches and getattr(getattr(handler, "server", None), "fetch_024_enabled", False) is True
    common = ()
    haves = ()
    detailed = False
    # Close the export even if the repository guard raises during its exit.
    with ExitStack() as stack:
        try:
            with guard():
                limits = _transport_limits(handler, repo, branches)
                tags = None
                if branches:
                    deadline = time.monotonic() + WORK_SECONDS
                    if getattr(limits, "tags_enabled", False):
                        from forge_large_tags import ref_inventory
                        inventory, tags = ref_inventory(repo, deadline=deadline, expected_limits=limits)
                    else:
                        inventory = multi.heads(repo, deadline=deadline)
                    snapshot = _multi_snapshot(inventory, tags)
                    if incremental:
                        import forge_large_negotiate
                        ctrl = forge_large_negotiate.parse_control(request, set(snapshot.capabilities())|{b"multi_ack_detailed"})
                        wants,haves,ready,detailed = ctrl.wants,ctrl.haves,ctrl.done,ctrl.detailed
                    else:
                        wants, ready = smart_http.upload_request(request, set(snapshot.capabilities()))
                    permitted = snapshot.authorize(wants)
                else:
                    current = tip(repo)
                    cap = {b"symref=HEAD:" + REF} if current is not None else set()
                    wants, ready = smart_http.upload_request(request, cap)
                    permitted = current is not None and wants == (current,)
                _check(reauthorize)
                if permitted:
                    tag_args = {"expected_tags": tags} if tags is not None else {}
                    if incremental and haves and (ready or detailed):
                        pack, size, common = multi.export_incremental_wants(
                            repo, inventory, wants, haves, deadline=deadline, expected_limits=limits,
                            negotiation_only=not ready, **tag_args)
                        # Encode only exact validated, client-offered commits.
                        if (not isinstance(common,tuple) or len(common)>1 or any(x not in haves for x in common)
                                or ((pack is None) != (not ready))):
                            if pack is not None:pack.close()
                            raise ValueError("Invalid certified fetch result")
                        if pack is not None:stack.callback(pack.close)
                    elif ready:
                        pack, size = (multi.export_wants(repo, inventory, wants, deadline=deadline,
                                                         expected_limits=limits, **tag_args)
                                      if branches else
                                      export(repo, current, deadline=time.monotonic() + WORK_SECONDS,
                                             expected_limits=limits))
                        stack.callback(pack.close)
        except PermissionError:
            raise
        except smart_http.ProtocolError:
            return _git_error(handler, smart_http.UPLOAD, b"invalid upload-pack request")
        except (ValueError, OSError, TimeoutError):
            return _git_error(handler, smart_http.UPLOAD, b"repository cannot be exported within Large Git limits")

        if not permitted:
            return _git_error(handler, smart_http.UPLOAD, b"requested object is not advertised")
        if not ready and not common:
            return _response(handler, smart_http.UPLOAD, smart_http.pkt(b"NAK\n"))
        try:
            if ready and not _pack_shape(pack, size, limits.pack_bytes):
                return _git_error(handler, smart_http.UPLOAD, b"invalid staged PACK")
            with guard():
                live = _transport_limits(handler, repo, branches)
                stayed = False
                if live == limits:
                    if tags is not None:
                        stayed = ref_inventory(repo, deadline=time.monotonic() + WORK_SECONDS,
                                               expected_limits=live) == (inventory, tags)
                    elif branches:
                        stayed = multi.heads(repo, deadline=time.monotonic() + WORK_SECONDS) == inventory
                    else:
                        stayed = tip(repo) == current
                _check(reauthorize)
        except PermissionError:
            raise
        except (ValueError, OSError):
            return _git_error(handler, smart_http.UPLOAD, b"repository changed; retry fetch")
        if not stayed:
            return _git_error(handler, smart_http.UPLOAD,
                              b"refs changed; retry fetch" if tags is not None else b"branch changed; retry fetch")
        if not ready:
            return _response(handler, smart_http.UPLOAD, forge_large_negotiate.prefix(common,done=False,detailed=detailed))
        options = {"write_seconds": EXTENDED_WRITE_SECONDS} if limits.extended else {}
        if common:options["negotiation"]=common
        return _send_pack(handler, pack, size, **options)


def _receive_tag(handler, repo, file, wire_pack, old, new, ref, guard, reauthorize, limits):
    from forge_large_graph import PublicationUncertain
    from forge_large_tags import EMPTY_PACK, PREFIX, create

    service = smart_http.RECEIVE
    if old != ZERO or new == ZERO:
        return _response(handler, service, receive_pack.report(ref, b"immutable tag; deletion or replacement refused"))
    if wire_pack and (wire_pack != len(EMPTY_PACK) or file.read(len(EMPTY_PACK)) != EMPTY_PACK):
        return _response(handler, service, receive_pack.report(
            ref, b"only lightweight tags on reachable commits; no new objects allowed"))
    try:
        with guard():
            live = _transport_limits(handler, repo, True)
            if live != limits:
                raise ValueError("Large Git tag profile changed")
            _check(reauthorize)
            create(repo, ref[len(PREFIX):].decode("ascii"), new.decode("ascii"),
                   deadline=time.monotonic() + WORK_SECONDS, authorize=lambda: _check(reauthorize),
                   expected_limits=limits, publication_guard=getattr(reauthorize, "publication_guard", None))
    except PermissionError:
        raise
    except PublicationUncertain:
        return _response(handler, service, receive_pack.report(ref, b"tag durability unknown; fetch refs before retry"))
    except (ValueError, OSError):
        return _response(handler, service, receive_pack.report(ref, b"tag not created; check reachable commit and tag limits"))
    return _response(handler, service, receive_pack.report(ref))


def _receive(handler, repo, guard, reauthorize, *, branches=False, expected_limits=None):
    import forge_large_graph as graph
    import forge_large_objects as objects
    if branches:
        import forge_large_multi as multi

    service = smart_http.RECEIVE
    size, _ = _framing(handler, MAX_REQUEST_BYTES)
    _reserve(repo, size if size is not None else MAX_REQUEST_BYTES)
    # The kernel owns this unlinked private file; a crash or a disconnect
    # cannot leave the request file in the repo for future service operations.
    with tempfile.TemporaryFile(mode="w+b", buffering=0, dir=repo) as file:
        meta = os.fstat(file.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink or meta.st_mode & 0o077:
            raise SpaceError(errno.EIO, "Private Git spool is unavailable")
        spool = _PackSpool(file, repo)
        wire_size = copy_request(handler, spool, MAX_REQUEST_BYTES, time.monotonic() + READ_SECONDS)
        prefix, wire_pack = spool.commit()
        if wire_size != len(prefix) + wire_pack:
            raise RequestError()
        if prefix == smart_http.FLUSH:
            # Stock stateless smart HTTP can probe the service before sending a
            # chunked upload. A flush-only probe never stages or mutates objects.
            _check(reauthorize)
            return _response(handler, service, b"")
        tagged = getattr(expected_limits, "tags_enabled", False)
        validate_ref = forge_refs.good_wire_branch if branches else None
        if tagged:
            from forge_large_tags import PREFIX as tag_prefix, good_wire as good_tag
            validate_ref = lambda value: forge_refs.good_wire_branch(value) or good_tag(value)
        try:
            old, new, ref, _ = receive_pack.split_request(prefix, ref_validator=validate_ref)
        except receive_pack.ReceiveError:
            return _git_error(handler, service, (b"expected one supported branch update with report-status"
                                                if branches else b"expected one main update with report-status"))
        if tagged and ref.startswith(tag_prefix):
            return _receive_tag(handler, repo, file, wire_pack, old, new, ref, guard, reauthorize, expected_limits)
        if new == ZERO or (not branches and ref != REF):
            return _response(handler, service, receive_pack.report(
                ref, b"branch deletion is not supported" if branches else
                b"only non-delete updates to refs/heads/main"))
        old, new = old.decode("ascii"), new.decode("ascii")
        branch = ref[len(forge_refs.PREFIX):].decode("ascii") if branches else "main"

        # No PACK is meaningful only on branch creation from an already
        # reachable commit. All subsequent origin/ancestry checks belong to
        # the multi-branch graph, even for an empty pack.
        no_pack_creation = branches and not wire_pack and old == graph.ZERO
        if not no_pack_creation and (wire_pack < 32 or file.read(4) != b"PACK"):
            return _response(handler, service,
                             receive_pack.report(ref, b"no ref update", unpack=b"invalid or missing PACK"))
        file.seek(0)
        deadline = time.monotonic() + WORK_SECONDS
        result = receive_pack.report(ref)
        try:
            with guard():
                current = (multi.heads(repo, deadline=deadline).get(branch) if branches else graph.tip(repo))
                if old != (current or ZERO.decode("ascii")):
                    result = receive_pack.report(ref, b"stale branch; fetch first" if branches else b"stale main; fetch first")
                else:
                    limits = _transport_limits(handler, repo, branches)
                    if expected_limits is not None and limits != expected_limits:
                        raise ValueError("Large Git repository profile changed")
                    # Per-request selection uses only the verified repo
                    # profile and the trusted startup flag, never wire data.
                    enlarged = (getattr(limits, "extended", False) and
                                getattr(getattr(handler, "server", None), "import_512_enabled", False) is True)
                    import_args = {"max_objects": objects.EXTENDED_MAX_OBJECTS} if enlarged else {}
                    publication_args = ({"incoming_limit": objects.EXTENDED_MAX_OBJECTS,
                                         "publication_guard": getattr(reauthorize, "publication_guard", None)}
                                        if enlarged else {})

                    def publish(staged):
                        authorize = lambda: _check(reauthorize)
                        if branches:
                            multi.receive_branch(repo, branch, old, new, staged,
                                                 deadline=deadline, authorize=authorize, expected_limits=limits,
                                                 **publication_args)
                        else:
                            graph.receive(repo, old, new, staged, deadline=deadline, authorize=authorize,
                                          expected_limits=limits, **publication_args)

                    if no_pack_creation:
                        publish({})
                    else:
                        # Keep named quarantine off the durable Forge volume. The
                        # graph inventory refuses extra repo-root entries, and
                        # its installer safely copies and fsyncs across devices.
                        scratch = tempfile.gettempdir()
                        use_delta = bool(getattr(getattr(handler, "server", None), "delta_enabled", False))
                        staged_pack = objects.stage_pack
                        if use_delta:
                            import forge_large_delta
                            staged_pack = forge_large_delta.stage_pack
                        # Canonical loose framing and the shared delta
                        # spools need the same byte reservation at either
                        # count. Only the larger count needs additional inodes.
                        delta_scratch = forge_large_delta.MAX_TEMP_BYTES if use_delta else 0
                        scratch_bytes = objects.MAX_PAYLOAD + MIB + delta_scratch
                        if enlarged:
                            _reserve(scratch, scratch_bytes, inodes=objects.EXTENDED_MAX_OBJECTS + 16)
                        else:
                            _reserve(scratch, scratch_bytes)
                        with tempfile.TemporaryDirectory(prefix="rv-large-quarantine-", dir=scratch) as area:
                            if getattr(getattr(handler,"server",None),"thin_enabled",False):
                                if not use_delta:raise ValueError("Invalid thin pack configuration")
                                from forge_large_bases import verified_bases
                                with verified_bases(repo,branches=branches,deadline=deadline,
                                                    authorize=lambda: _check(reauthorize),
                                                    expected_limits=limits) as lookup:
                                    prepared=staged_pack(file,Path(area),deadline=deadline,external_base=lookup,
                                                         **import_args)
                                publish(prepared)
                            else:
                                publish(staged_pack(file, Path(area), deadline=deadline, **import_args))
        except PermissionError:
            raise
        except (ValueError, OSError, TimeoutError) as exc:
            # Exceptions may contain internal paths or object evidence. Send
            # only fixed client-facing details, never the exception text.
            if isinstance(exc, objects.UnsupportedDelta):
                enabled=bool(getattr(getattr(handler,"server",None),"delta_enabled",False))
                why=(b"Unsupported PACK delta: send in-pack bases or full objects"
                     if enabled else b"PACK deltas are not supported; use git -c pack.window=0 push")
                if getattr(getattr(handler,"server",None),"thin_enabled",False):
                    why=b"Required delta base unavailable; fetch, then retry with a self-contained pack"
                result = receive_pack.report(ref, b"no ref update", unpack=why)
            elif isinstance(exc, graph.PublicationUncertain):
                result = receive_pack.report(ref, b"publication durability unknown; fetch branch before retry"
                                             if branches else b"publication durability unknown; fetch main before retry")
            elif isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
                result = receive_pack.report(ref, b"no ref update", unpack=b"storage budget exceeded")
            else:
                result = receive_pack.report(ref, (b"branch not updated or could not be confirmed; fetch before retry"
                                                  if branches else b"main not updated or could not be confirmed; fetch before retry"),
                                             unpack=b"Large Git validation or publication refused")
    return _response(handler, service, result)


def serve(handler, repo, tail, *, guard, reauthorize, slots):
    """Serve one already scoped/authenticated Large Git request.

    repo is the trusted, already marked Path for this repo; the body never
    supplies a path. guard() is a context manager taking the existing scoped
    repository/native operation lock and rechecking the access grant. Its
    failures propagate to the outer Forge server. reauthorize() rechecks live
    Git credentials and repo ACL, returning True/None or raising/returning
    False on denial (other return values also fail closed). It must not try to reacquire the repo lock.
    Only server.branch_enabled opts this transport into named branches; old
    Large Git callers retain their main-only policy when it is off.
    """
    repo = Path(repo)
    branches = bool(getattr(getattr(handler, "server", None), "branch_enabled", False))
    service = ENDPOINTS.get((handler.command, tail))
    if service is None:
        return handler.reply(404, b"Endpoint unavailable\n")
    if handler.command == "GET":
        from forge_large_graph import tip
        if branches:
            import forge_large_multi as multi
        try:
            with guard():
                _check(reauthorize)
                limits = _transport_limits(handler, repo, branches)
                tags = None
                if getattr(limits, "tags_enabled", False):
                    from forge_large_tags import ref_inventory
                    inventory, tags = ref_inventory(repo, deadline=time.monotonic() + WORK_SECONDS,
                                                    expected_limits=limits)
                else:
                    inventory = multi.heads(repo, deadline=time.monotonic() + WORK_SECONDS) if branches else None
                current = None if branches else tip(repo)
                data = _advertisement(service, current,
                                      _header(handler.headers, "Git-Protocol") == ["version=1"],
                                      deltas=bool(getattr(getattr(handler, "server", None), "delta_enabled", False)),
                                      heads=inventory, tags=tags,
                                      negotiate=branches and getattr(getattr(handler,"server",None),"fetch_024_enabled",False) is True,
                                      thin=bool(getattr(getattr(handler, "server", None), "thin_enabled", False)))
        except PermissionError:
            raise
        except (ValueError, OSError):
            return handler.reply(503, b"Repository unavailable\n")
        return handler.reply(200, data, _mime(service, "advertisement"))

    if _header(handler.headers, "Content-Type") != [_mime(service, "request")]:
        return handler.reply(415, b"Unsupported content type\n")
    if not slots.acquire(False):
        return handler.reply(429, b"Large Git transfer busy; retry later\n", extra=[("Retry-After", "30")])
    try:
        try:
            with guard():
                _check(reauthorize)
                limits = _transport_limits(handler, repo, branches)
        except PermissionError:
            raise
        except (ValueError, OSError):
            return handler.reply(503, b"Repository unavailable\n")
        # No repository/native lock is held during client body or PACK streaming.
        try:
            if service == smart_http.UPLOAD:
                return _upload(handler, repo, guard, reauthorize, branches=branches)
            return _receive(handler, repo, guard, reauthorize, branches=branches, expected_limits=limits)
        except RequestError as exc:
            return handler.reply(exc.status, b"Invalid or oversized Git request\n")
        except PermissionError:
            raise
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, errno.EDQUOT):
                return handler.reply(507, b"Large Git spool space unavailable\n")
            if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
                return None
            return handler.reply(503, b"Large Git request could not be staged\n")
    finally:
        slots.release()
