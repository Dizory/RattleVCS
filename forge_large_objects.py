"""Forge-only, bounded interoperability for ordinary SHA-1 Git loose objects.

Only full PACK v2 objects enter here. No refs/authorization or public paths
are selected here; callers supply private, seekable input and quarantine.
Validate metadata semantics and reachable graphs separately before publication.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import io
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import stat
import struct
import subprocess
import tempfile
import time
import zlib

APP = Path(__file__).resolve().parent
BLOBSTREAM = APP / "rv-blobstream"
MIB = 1024 * 1024
CHUNK = 64 * 1024
MAX_BLOB = 32 * MIB
MAX_METADATA = 256 * 1024
MAX_WIRE = 40 * MIB
MAX_MEMBER = 33 * MIB
MAX_OBJECTS = 128
EXTENDED_MAX_OBJECTS = 512
MAX_PAYLOAD = 48 * MIB
MAX_HEADER = 32
KINDS = {1: b"commit", 2: b"tree", 3: b"blob"}
TYPES = {v: k for k, v in KINDS.items()}
OID = re.compile(r"[0-9a-f]{40}\Z", flags=re.ASCII)
DECIMAL = re.compile(rb"(?:0|[1-9][0-9]{0,7})\Z")
FILE_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class ObjectError(ValueError):
    """Object format, resource budget or integrity failure."""


class UnsupportedDelta(ObjectError):
    """A recognized Git offset/reference delta is outside this full-object mode."""


@dataclass(frozen=True)
class Object:
    oid: str
    typ: bytes
    size: int
    path: Path
    crc32: int


def _time(deadline):
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise ObjectError("Invalid object deadline")
    left = deadline - time.monotonic()
    if left <= 0:
        raise ObjectError("Object work deadline")
    return left


def _check_oid(value):
    if not isinstance(value, str) or not OID.fullmatch(value) or value == "0" * 40:
        raise ObjectError("Invalid Git object ID")


def _size_limit(typ):
    return MAX_BLOB if typ == b"blob" else MAX_METADATA


def _identity(info):
    return info.st_dev, info.st_ino


def _stable(info):
    return (_identity(info), info.st_mode, info.st_uid, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def _small_read(file, n, deadline):
    _time(deadline)
    data = file.read(n)
    if not isinstance(data, bytes) or len(data) > n:
        raise ObjectError("Invalid object input stream")
    return data


def _exact(file, n, deadline):
    out = bytearray()
    while len(out) < n:
        data = _small_read(file, n - len(out), deadline)
        if not data:
            raise ObjectError("Truncated Git object")
        out.extend(data)
    return bytes(out)


def _write(out, data, deadline):
    view = memoryview(data)
    written = 0
    while written < len(view):
        _time(deadline)
        n = out.write(view[written:])
        if type(n) is not int or not 1 <= n <= len(view) - written:
            raise ObjectError("Object output failed")
        written += n


@contextmanager
def _quarantine(path):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise ObjectError("Unsafe object quarantine")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ObjectError("Unsafe object quarantine")
        yield path, fd, _identity(info)
    finally:
        os.close(fd)


@contextmanager
def _pack_source(pack_file, directory, deadline):
    """Use a physical seekable descriptor; buffered input can prefetch."""
    if not pack_file.seekable():
        raise ObjectError("Pack source must be seekable")
    if isinstance(pack_file, io.FileIO):
        status = os.fstat(pack_file.fileno())
        if not stat.S_ISREG(status.st_mode):
            raise ObjectError("Pack source must be regular")
        start, end = pack_file.tell(), status.st_size
        if not 32 <= end - start <= MAX_WIRE:
            raise ObjectError("Pack wire size limit")
        yield pack_file, start, end
        if _stable(os.fstat(pack_file.fileno())) != _stable(status):
            raise ObjectError("Pack source changed")
        pack_file.seek(end)
        return
    with tempfile.TemporaryFile(mode="w+b", buffering=0, dir=directory) as spool:
        total = 0
        while True:
            data = _small_read(pack_file, min(CHUNK, MAX_WIRE + 1 - total), deadline)
            if not data:
                break
            total += len(data)
            if total > MAX_WIRE:
                raise ObjectError("Pack wire size limit")
            _write(spool, data, deadline)
        if total < 32:
            raise ObjectError("Truncated Pack")
        spool.seek(0)
        yield spool, 0, total


def _pack_digest(source, start, end, deadline):
    digest = hashlib.sha1(usedforsecurity=False)
    source.seek(start)
    remaining = end - start - 20
    while remaining:
        data = _exact(source, min(CHUNK, remaining), deadline)
        digest.update(data)
        remaining -= len(data)
    if digest.digest() != _exact(source, 20, deadline):
        raise ObjectError("PACK trailer mismatch")


def _entry(source, pos, end, deadline):
    source.seek(pos)
    if pos >= end:
        raise ObjectError("Missing PACK entry")
    first = _exact(source, 1, deadline)[0]
    code = (first >> 4) & 7
    if code in (6, 7):
        raise UnsupportedDelta("Only full PACK entries supported; use git -c pack.window=0")
    typ = KINDS.get(code)
    if typ is None:
        raise ObjectError("Unsupported PACK entry type")
    c, size, shift = first, first & 15, 4
    while c & 128:
        if shift > 25 or source.tell() >= end:
            raise ObjectError("Invalid PACK entry length")
        c = _exact(source, 1, deadline)[0]
        size |= (c & 127) << shift
        shift += 7
    if shift != 4 and c == 0:
        raise ObjectError("Noncanonical PACK entry length")
    if size > _size_limit(typ) or end - source.tell() < 8:
        raise ObjectError("PACK full entry exceeds size limit")
    return typ, size, source.tell()


def _decode_member(source, offset, size, accept, deadline):
    """Stream native provisional stdout, enforcing a cap before every read."""
    source.seek(offset)
    cmd = [str(BLOBSTREAM), "--member", str(size)]
    _time(deadline)
    with subprocess.Popen(cmd, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          close_fds=True) as process:
        try:
            remaining = size
            footer = bytearray()
            with selectors.DefaultSelector() as selector:
                fd = process.stdout.fileno()
                selector.register(fd, selectors.EVENT_READ)
                while True:
                    if not selector.select(_time(deadline)):
                        raise ObjectError("Native blob work deadline")
                    data = os.read(fd, min(CHUNK, remaining + 8 - len(footer) + 1))
                    if not data:
                        break
                    take = min(len(data), remaining)
                    if take:
                        accept(data[:take] if take < len(data) else data)
                        remaining -= take
                    if take < len(data):
                        if len(footer) + len(data) - take > 8:
                            raise ObjectError("Native blob output exceeded exact length")
                        footer.extend(data[take:])
            try:
                status = process.wait(timeout=_time(deadline))
            except subprocess.TimeoutExpired as exc:
                raise ObjectError("Native blob work deadline") from exc
            if status != 0 or remaining or len(footer) != 8:
                raise ObjectError("Native blob member rejected")
            consumed = int.from_bytes(footer, "big")
            if not 8 <= consumed <= MAX_MEMBER:
                raise ObjectError("Invalid native member consumption")
            return consumed
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def _entry_crc(source, start, end, deadline):
    source.seek(start)
    count = end - start
    crc = 0
    while count:
        data = _exact(source, min(CHUNK, count), deadline)
        crc = zlib.crc32(data, crc)
        count -= len(data)
    return crc


def _unlink_owned(directory_fd, name, ident):
    try:
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if _identity(current) == ident:
            os.unlink(name, dir_fd=directory_fd)
    except FileNotFoundError:
        pass


def _stage_entry(source, pos, body_start, end, typ, size, directory, directory_fd,
                 owner, objects, installed, deadline):
    part = ".rv-large-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    stage_fd = os.open(part, flags, 0o600, dir_fd=directory_fd)
    ident = _identity(os.fstat(stage_fd))
    try:
        with os.fdopen(stage_fd, "wb") as target:
            digest = hashlib.sha1(usedforsecurity=False)
            codec = zlib.compressobj(1)
            compressed_size = 0

            def encoded(data):
                nonlocal compressed_size
                compressed_size += len(data)
                if compressed_size > MAX_MEMBER:
                    raise ObjectError("Staged loose object exceeds size limit")
                _write(target, data, deadline)

            def accept(data):
                digest.update(data)
                encoded(codec.compress(data))

            accept(typ + b" " + str(size).encode("ascii") + b"\0")
            consumed = _decode_member(source, body_start, size, accept, deadline)
            boundary = body_start + consumed
            if boundary > end:
                raise ObjectError("Member overlapped PACK trailer")
            encoded(codec.flush())
            target.flush()
            os.fsync(target.fileno())
        oid = digest.hexdigest()
        _check_oid(oid)
        if oid in objects:
            raise ObjectError("Duplicate object in PACK")
        crc = _entry_crc(source, pos, boundary, deadline)
        if _identity(directory.lstat()) != owner:
            raise ObjectError("Quarantine directory replaced")
        os.link(part, oid, src_dir_fd=directory_fd, dst_dir_fd=directory_fd, follow_symlinks=False)
        installed.append((oid, ident))
        objects[oid] = Object(oid, typ, size, directory / oid, crc)
        return boundary
    finally:
        _unlink_owned(directory_fd, part, ident)


def _intake_limit(value):
    # This is selected by the caller from an already pinned repo profile,
    # never from a PACK header, client option or HTTP field.
    if value is None:
        return MAX_OBJECTS
    if type(value) is not int or value not in (MAX_OBJECTS, EXTENDED_MAX_OBJECTS):
        raise ObjectError("Invalid PACK object count limit")
    return value


def stage_pack(pack_file, quarantine: Path, *, deadline: float,
               max_objects=None) -> dict[str, Object]:
    """Stage std loose objects from a seekable file at the PACK v2 header.

    Byte-level checks only. The trailer is verified before native decoding;
    CRC32 is measured per full entry (a PACK alone has no IDX CRC field).
    The default 128-record cap is deliberately unchanged. Only the trusted
    caller may supply the already authorized, pinned extended-profile cap.
    """
    max_objects = _intake_limit(max_objects)
    objects = {}
    installed = []
    with _quarantine(quarantine) as (directory, directory_fd, owner):
        try:
            with _pack_source(pack_file, directory, deadline) as (source, start, end):
                source.seek(start)
                magic, version, count = struct.unpack("!4sII", _exact(source, 12, deadline))
                if magic != b"PACK" or version != 2 or count > max_objects:
                    raise ObjectError("PACK format or object count limit")
                _pack_digest(source, start, end, deadline)
                pos, entries_end, total = start + 12, end - 20, 0
                for _ in range(count):
                    typ, size, body_start = _entry(source, pos, entries_end, deadline)
                    total += size
                    if total > MAX_PAYLOAD:
                        raise ObjectError("PACK uncompressed budget")
                    pos = _stage_entry(source, pos, body_start, entries_end, typ, size, directory,
                                       directory_fd, owner, objects, installed, deadline)
                if pos != entries_end:
                    raise ObjectError("Unclaimed PACK bytes")
                if _identity(directory.lstat()) != owner:
                    raise ObjectError("Quarantine directory replaced")
                os.fsync(directory_fd)
        except BaseException:
            for name, ident in reversed(installed):
                _unlink_owned(directory_fd, name, ident)
            raise
    return objects


def _header(raw):
    typ, sep, number = raw.partition(b" ")
    if not sep or typ not in TYPES or not DECIMAL.fullmatch(number):
        raise ObjectError("Invalid canonical loose object header")
    size = int(number)
    if size > _size_limit(typ):
        raise ObjectError("Canonical loose object exceeds size limit")
    return typ, size


def _read_loose(path, expected_oid, *, header, accept, deadline):
    """Decode only verified canonical framing into fixed-size buffers."""
    _check_oid(expected_oid)
    decoder = zlib.decompressobj()
    digest = hashlib.sha1(usedforsecurity=False)
    prefix = bytearray()
    typ, size, seen = None, None, 0
    with os.fdopen(os.open(path, FILE_OPEN), "rb", buffering=0) as source:
        original = os.fstat(source.fileno())
        if not stat.S_ISREG(original.st_mode) or not 8 <= original.st_size <= MAX_MEMBER:
            raise ObjectError("Unsafe or oversized loose object")
        remaining = original.st_size
        pending = b""
        while not decoder.eof:
            if not pending:
                if not remaining:
                    raise ObjectError("Truncated loose zlib member")
                pending = _exact(source, min(CHUNK, remaining), deadline)
                remaining -= len(pending)
            _time(deadline)
            try:
                out = decoder.decompress(pending, CHUNK)
            except zlib.error as exc:
                raise ObjectError("Invalid loose zlib member") from exc
            tail = decoder.unconsumed_tail
            if not out and len(tail) == len(pending) and not decoder.eof:
                raise ObjectError("Loose decoder made no progress")
            pending = tail
            digest.update(out)
            if typ is None:
                sep = out.find(b"\0")
                n = len(out) if sep < 0 else sep
                if len(prefix) + n >= MAX_HEADER:
                    raise ObjectError("Oversized loose object header")
                prefix.extend(out[:n])
                if sep < 0:
                    continue
                typ, size = _header(bytes(prefix))
                header(typ, size)
                out = out[sep + 1:]
            if out:
                seen += len(out)
                if seen > size:
                    raise ObjectError("Excess loose object bytes")
                accept(out)
        if (typ is None or seen != size or pending or decoder.unused_data or remaining
                or digest.hexdigest() != expected_oid
                or _stable(os.fstat(source.fileno())) != _stable(original)):
            raise ObjectError("Loose object length, identity or OID mismatch")
    return typ, size


def inspect_loose(path, expected_oid, *, metadata=False, deadline):
    """Verify a standard loose object; allocate a body only by explicit request."""
    prefix_body = None

    def header(_typ, size):
        nonlocal prefix_body
        if metadata and size <= MAX_METADATA:
            prefix_body = bytearray()

    def accept(data):
        if prefix_body is not None:
            prefix_body.extend(data)

    typ, size = _read_loose(path, expected_oid, header=header, accept=accept, deadline=deadline)
    return typ, size, bytes(prefix_body) if prefix_body is not None else None


def _packet_entry_header(typ, size):
    first = (TYPES[typ] << 4) | (size & 15)
    size >>= 4
    data = bytearray((first | (128 if size else 0),))
    while size:
        byte = size & 127
        size >>= 7
        data.append(byte | (128 if size else 0))
    return bytes(data)


def emit_member(path, expected_oid, out, *, deadline):
    """Emit one full PACK entry to a staged writer; discard partial output on failure."""
    codec = zlib.compressobj(1)
    wrote = 0

    def encoded(data):
        nonlocal wrote
        wrote += len(data)
        if wrote > MAX_MEMBER:
            raise ObjectError("Export member exceeds size limit")
        _write(out, data, deadline)

    def header(typ, size):
        _write(out, _packet_entry_header(typ, size), deadline)

    def accept(data):
        encoded(codec.compress(data))

    _read_loose(path, expected_oid, header=header, accept=accept, deadline=deadline)
    encoded(codec.flush())
