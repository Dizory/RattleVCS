"""Private, same-origin Git LFS Basic endpoints (no redirect or auth in JSON).

The surrounding Forge handler must use its normal canonical request-target
check and pass only an exact ROUTE.fullmatch(...), before Smart HTTP dispatch.
It may defer Expect: 100-continue for a matching PUT; this module sends an
interim response only when an authorized, valid object stream will be read.
"""
from contextlib import contextmanager
import ipaddress
import json
import re
import threading
import time
from urllib.parse import urlsplit

import forge_auth as auth
import forge_lfs_store as errors

MIME = "application/vnd.git-lfs+json"
OCTETS = "application/octet-stream"
MAX_BATCH_BYTES = 12 * 1024
MAX_BATCH_OBJECTS = 64
MAX_OBJECT_BYTES = errors.MAX_OBJECT_BYTES
MAX_TRANSFERS = 8
BATCH_SECONDS = 8
TRANSFER_SECONDS = errors.UPLOAD_SECONDS
IDLE_SECONDS = 12
CHUNK_BYTES = 256 * 1024
MAX_ACTIVE = 4
_GATE = threading.BoundedSemaphore(MAX_ACTIVE)
_ROUTE_SLUG = r"([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
ROUTE = re.compile(r"/git/" + _ROUTE_SLUG + r"\.git/info/lfs/objects/(batch|[0-9a-f]{64})", re.ASCII)
_OID = re.compile(r"[0-9a-f]{64}", re.ASCII)
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_MEDIA = re.compile(r"application/vnd\.git-lfs\+json(?:\s*;\s*charset\s*=\s*(?:utf-8|\"utf-8\"))?",
                    re.ASCII | re.IGNORECASE)


class _Request(ValueError):
    def __init__(self, status, message, *, extra=()):
        super().__init__(message)
        self.status = status
        self.extra = extra


def match(path):
    return ROUTE.fullmatch(path) if isinstance(path, str) else None


def canonical_origin(value):
    """Return a configured HTTPS origin or fail closed (no request Host fallback)."""
    if not isinstance(value, str) or not 1 <= len(value) <= 265 or not value.isascii():
        raise ValueError("Invalid public LFS origin")
    try:
        split = urlsplit(value)
        hostname, port = split.hostname, split.port
    except ValueError:
        raise ValueError("Invalid public LFS origin") from None
    if (split.scheme != "https" or not hostname or split.username is not None or split.password is not None
            or split.path or split.query or split.fragment or port == 0):
        raise ValueError("Invalid public LFS origin")
    if ":" in hostname:
        try:
            ipaddress.IPv6Address(hostname)
        except ValueError:
            raise ValueError("Invalid public LFS origin") from None
        if "%" in hostname:
            raise ValueError("Invalid public LFS origin")
        expected = "[" + hostname + "]"
    else:
        if len(hostname) > 253 or not all(_DNS_LABEL.fullmatch(part) for part in hostname.split(".")):
            raise ValueError("Invalid public LFS origin")
        expected = hostname
    if port is not None:
        expected += ":" + str(port)
    if value != "https://" + expected:
        # Reject components urlsplit normalizes (controls, case, empty ':',
        # request-like delimiters) rather than silently accepting a new origin.
        raise ValueError("Invalid public LFS origin")
    return value


def _json(handler, status, result, *, extra=()):
    raw = json.dumps(result, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return handler.reply(status, raw, MIME, challenge=status == 401, extra=extra)


def _error(handler, code, message, *, extra=()):
    return _json(handler, code, {"message": message}, extra=extra)


def _refresh(handler, credential, slug, write):
    username, witness = credential
    store = handler.server.store
    if store.access(username, slug) == "none":
        raise _Request(404, "Repository unavailable")
    if not store.git_access(username, witness, slug, write):
        raise _Request(403, "Credentials do not permit this operation")


def _authenticate(handler, slug, write):
    credentials = handler.basic(slug)
    if credentials is None:
        raise _Request(401, "Credentials required")
    _refresh(handler, credentials, slug, write)
    return credentials


def _length(handler, limit, *, upload=False):
    headers = handler.headers
    # The Basic service accepts exactly one Content-Length and identity bytes.
    if headers.get_all("Transfer-Encoding", []) or headers.get_all("Content-Encoding", []):
        raise _Request(400, "Encoded body transfers are not supported")
    if headers.get_all("Content-Range", []):
        raise _Request(400, "Resumable upload is not supported")
    values = headers.get_all("Content-Length", [])
    if not values:
        raise _Request(411, "Content-Length required")
    if len(values) != 1 or not re.fullmatch(r"[0-9]{1,10}", values[0], re.ASCII):
        raise _Request(400, "Invalid Content-Length")
    size = int(values[0])
    if size > limit:
        raise _Request(413, "Request body exceeds limit")
    expectations = headers.get_all("Expect", [])
    if expectations and (
        not upload or len(expectations) != 1 or expectations[0].lower() != "100-continue"
        or getattr(handler, "request_version", "") != "HTTP/1.1"
    ):
        raise _Request(417, "Expectation not supported")
    return size, bool(expectations)


def _deadline(handler, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("LFS deadline elapsed")
    handler.connection.settimeout(min(remaining, IDLE_SECONDS))


class _Body:
    """Bound each read to the HTTP body and wall deadline, without over-reading."""
    def __init__(self, handler, length, deadline, *, send_continue=False):
        self.handler = handler
        self.remaining = length
        self.deadline = deadline
        self.send_continue = send_continue

    def read(self, length=-1):
        need = min(self.remaining, CHUNK_BYTES, length if length >= 0 else CHUNK_BYTES)
        if need <= 0:
            return b""
        try:
            _deadline(self.handler, self.deadline)
            if self.send_continue:
                self.send_continue = False
                self.handler.send_response_only(100)
                self.handler.end_headers()
            # A buffered read(n) may perform an unbounded sequence of short
            # socket reads. read1 does at most one before rechecking the wall.
            part = self.handler.rfile.read1(need)
        except TimeoutError:
            raise _Request(408, "Object transfer timed out") from None
        if not part or len(part) > need:
            raise _Request(400, "Incomplete request body")
        self.remaining -= len(part)
        return part


def _pairs(entries):
    row = {}
    for key, value in entries:
        if key in row:
            raise ValueError("Duplicate JSON member")
        row[key] = value
    return row


def _constant(_name):
    raise ValueError("Non-standard JSON number")


def _parse_batch(raw, maximum_size):
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise _Request(400, "Malformed batch JSON") from None
    if type(request) is not dict or set(request) - {"operation", "objects", "transfers", "ref", "hash_algo"}:
        raise _Request(400, "Invalid batch request")
    operation = request.get("operation")
    if operation not in ("upload", "download"):
        raise _Request(422, "Unsupported batch operation")
    if request.get("hash_algo", "sha256") != "sha256":
        raise _Request(422, "Only SHA-256 object identifiers are supported")
    modes = request.get("transfers", ["basic"])
    if (
        type(modes) is not list or not 1 <= len(modes) <= MAX_TRANSFERS
        or any(type(mode) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", mode, re.ASCII) for mode in modes)
        or "basic" not in modes
    ):
        raise _Request(422, "Only the Basic transfer adapter is supported")
    branch = request.get("ref")
    if branch is not None and (
        type(branch) is not dict or set(branch) != {"name"} or not isinstance(branch["name"], str)
        or not 1 <= len(branch["name"]) <= 256
        or any(ord(char) < 33 or ord(char) > 126 for char in branch["name"])
    ):
        # Access is currently repository scoped; this hint is never a path.
        raise _Request(400, "Invalid batch reference hint")
    objects = request.get("objects")
    if type(objects) is not list or not objects:
        raise _Request(400, "Batch requires 1 to 64 objects")
    if len(objects) > MAX_BATCH_OBJECTS:
        raise _Request(413, "Batch contains too many objects")
    rows = []
    seen = set()
    for item in objects:
        if type(item) is not dict or set(item) != {"oid", "size"}:
            raise _Request(400, "Invalid object metadata")
        oid, size = item["oid"], item["size"]
        if not isinstance(oid, str) or not _OID.fullmatch(oid) or oid in seen:
            raise _Request(400, "Invalid or duplicate object identifier")
        if type(size) is not int or not 0 <= size <= maximum_size:
            raise _Request(422, "Invalid object size or object exceeds limit")
        seen.add(oid)
        rows.append((oid, size))
    return operation, rows


def _href(origin, slug, oid):
    return origin + "/git/" + slug + ".git/info/lfs/objects/" + oid


def _batch(handler, origin, storage, slug):
    credential = _authenticate(handler, slug, False)
    media = handler.headers.get_all("Content-Type", [])
    if len(media) != 1 or len(media[0]) > 120 or not _MEDIA.fullmatch(media[0]):
        raise _Request(415, "Expected Git LFS JSON content type")
    length, _more = _length(handler, MAX_BATCH_BYTES)
    deadline = time.monotonic() + BATCH_SECONDS
    stream = _Body(handler, length, deadline)
    raw = bytearray()
    while stream.remaining:
        raw.extend(stream.read(stream.remaining))
    operation, request = _parse_batch(raw, MAX_OBJECT_BYTES)
    _refresh(handler, credential, slug, operation == "upload")
    result = []
    for oid, size in request:
        _deadline(handler, deadline)
        row = {"oid": oid, "size": size}
        known = storage.size(slug, oid)
        if known is not None and (type(known) is not int or not 0 <= known <= MAX_OBJECT_BYTES):
            raise _Request(503, "Object storage unavailable")
        if known is not None and known != size:
            row["error"] = {"code": 422, "message": "Object size differs from the request"}
        elif operation == "download" and known is None:
            row["error"] = {"code": 404, "message": "Object unavailable"}
        elif (operation == "upload" and known is None) or operation == "download":
            # False tells Git LFS to find its own credentials for this same
            # canonical URL. Never return the Batch Authorization or any token.
            row["authenticated"] = False
            row["actions"] = {operation: {"href": _href(origin, slug, oid)}}
        result.append(row)
    return _json(handler, 200, {"transfer": "basic", "hash_algo": "sha256", "objects": result})


def _put(handler, storage, slug, oid):
    credential = _authenticate(handler, slug, True)
    size, expectation = _length(handler, MAX_OBJECT_BYTES, upload=True)
    # Git LFS 3.6.1 may sniff the media type. Always store exact raw bytes;
    # upstream metadata never controls rendering or the GET content type.
    deadline = time.monotonic() + TRANSFER_SECONDS
    stream = _Body(handler, size, deadline, send_continue=expectation)

    @contextmanager
    def publication_guard():
        # Serialize only the short ACL+visibility commit with account changes.
        # LFS holds its own writer lock; never take the Git repo lock here.
        store = handler.server.store
        with store._connection(write=True):
            if time.monotonic() >= deadline:
                raise _Request(408, "Object transfer timed out")
            _refresh(handler, credential, slug, True)
            yield

    storage.upload(slug, oid, size, stream, deadline=deadline, publication_guard=publication_guard)
    if stream.remaining:
        raise _Request(503, "Object storage did not complete the upload")
    return handler.reply(200)


def _binary(handler, stream, size, deadline):
    _deadline(handler, deadline)
    handler.close_connection = True
    # Once headers start, never attempt to append a second response on failure.
    try:
        handler.send_response(200)
        for key, value in (
            ("Content-Type", OCTETS), ("Content-Length", str(size)), ("Connection", "close"),
            ("Cache-Control", "private, no-store"), ("Content-Disposition", "attachment"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Content-Security-Policy", "default-src 'none'; sandbox"), ("Accept-Ranges", "none"),
        ):
            handler.send_header(key, value)
        handler.end_headers()
        remaining = size
        while remaining:
            _deadline(handler, deadline)
            payload = stream.read(min(CHUNK_BYTES, remaining))
            if not payload or len(payload) > remaining:
                break  # HTTP Content-Length makes a premature close a failed download.
            _deadline(handler, deadline)
            handler.wfile.write(payload)
            remaining -= len(payload)
    except (OSError, ValueError):
        pass


def _get(handler, storage, slug, oid):
    credential = _authenticate(handler, slug, False)
    _length_values = handler.headers.get_all("Content-Length", [])
    if _length_values not in ([], ["0"]) or handler.headers.get_all("Transfer-Encoding", []):
        raise _Request(400, "Download requests cannot include a body")
    if handler.headers.get_all("Range", []) or handler.headers.get_all("If-Range", []):
        raise _Request(416, "Download ranges are not supported")
    deadline = time.monotonic() + TRANSFER_SECONDS
    with storage.open(slug, oid) as (source, size):
        if type(size) is not int or not 0 <= size <= MAX_OBJECT_BYTES:
            raise _Request(503, "Object storage unavailable")
        _refresh(handler, credential, slug, False)
        return _binary(handler, source, size, deadline)


def handle(handler, route):
    """Dispatch an exact LFS route. Never use cookies or the request Host."""
    storage = getattr(handler.server, "lfs", None)
    if storage is None:
        return _error(handler, 404, "Repository unavailable")
    if route is None or route.group(0) != handler.path:
        return _error(handler, 404, "Repository unavailable")
    raw_parts = getattr(handler, "requestline", "").split()
    if raw_parts and (len(raw_parts) < 2 or raw_parts[1] != handler.path):
        return _error(handler, 404, "Repository unavailable")
    slug, action = route.groups()
    if not auth.good_slug(slug):
        return _error(handler, 404, "Repository unavailable")
    methods = ("POST",) if action == "batch" else ("GET", "PUT")
    if handler.command not in methods:
        return _error(handler, 405, "Method not supported", extra=(("Allow", ", ".join(methods)),))
    try:
        origin = canonical_origin(handler.server.origin)
    except ValueError:
        return _error(handler, 503, "Public object endpoint unavailable")
    if not _GATE.acquire(blocking=False):
        return _error(handler, 429, "Object service busy", extra=(("Retry-After", "1"),))
    try:
        try:
            if action == "batch":
                return _batch(handler, origin, storage, slug)
            if handler.command == "PUT":
                return _put(handler, storage, slug, action)
            return _get(handler, storage, slug, action)
        except _Request as exc:
            return _error(handler, exc.status, str(exc), extra=exc.extra)
        except errors.LFSBusy:
            return _error(handler, 429, "Object service busy", extra=(("Retry-After", "1"),))
        except errors.LFSQuota:
            return _error(handler, 507, "Object storage limit reached")
        except errors.LFSIntegrity:
            return _error(handler, 422, "Object size or SHA-256 mismatch")
        except TimeoutError:
            return _error(handler, 408, "Object transfer timed out")
        except FileNotFoundError:
            return _error(handler, 404, "Object unavailable")
        except (errors.LFSStorage, auth.StoreError, OSError):
            return _error(handler, 503, "Object storage unavailable")
    finally:
        _GATE.release()
