"""Stage bounded OFS/REF Git PACK v2 objects in quarantine.

The default mode is self-contained only. Thin REF deltas may borrow a
canonical loose base solely through an explicitly scoped, trusted callback.
Borrowed bases are never returned as incoming objects. Staged loose objects
still require the graph's separate reachability and publication checks.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import secrets
import selectors
import struct
import stat
import subprocess
import tempfile
import time
import zlib

import forge_large_objects as full

DELTASTREAM = full.APP / "rv-deltastream"
MAX_PROGRAM = 4 * full.MIB
MAX_PROGRAM_TOTAL = 8 * full.MIB
MAX_TEMP_BYTES = MAX_PROGRAM_TOTAL + MAX_PROGRAM + full.MAX_BLOB
MAX_DEPTH = 8
MAX_WORK_SECONDS = 150
MAX_EXTERNAL_BASES = 16
MAX_EXTERNAL_BYTES = 64 * full.MIB
MAX_MATERIALIZED_BASE_BYTES = 128 * full.MIB
MAX_EXTERNAL_LOOKUPS = full.MAX_OBJECTS
MAX_RESOLUTION_CHECKS = 32768


class _BaseAuthorizationChanged(Exception):
    pass


@dataclass(frozen=True)
class _Delta:
    offset: int
    base: int | str
    base_size: int
    target_size: int
    crc: int


@dataclass(frozen=True)
class _Pending:
    delta: _Delta
    program_start: int
    program_size: int


def _byte(source, end, deadline):
    if source.tell() >= end:
        raise full.ObjectError("Truncated PACK delta entry")
    return full._exact(source, 1, deadline)[0]


def _delta_header(source, first, pos, end, offsets, deadline):
    code = (first >> 4) & 7
    value, number, shift = first, first & 15, 4
    while value & 128:
        if shift > 25:
            raise full.ObjectError("Invalid PACK entry length")
        value = _byte(source, end, deadline)
        number |= (value & 127) << shift
        shift += 7
    if (shift != 4 and value == 0) or not 2 <= number <= MAX_PROGRAM:
        raise full.ObjectError("PACK delta program size limit")

    if code == 6:
        # Git uses (offset + 1) before each continuation multiplication.
        # Offsets are relative to the entry header, not the PACK start.
        digit = _byte(source, end, deadline)
        distance = digit & 127
        while digit & 128:
            if distance >= full.MAX_WIRE:
                raise full.ObjectError("Invalid PACK delta offset")
            digit = _byte(source, end, deadline)
            distance = ((distance + 1) << 7) + (digit & 127)
        base = pos - distance
        if not distance or base not in offsets:
            raise full.ObjectError("Invalid PACK delta base offset")
    else:
        if end - source.tell() < 20:
            raise full.ObjectError("Truncated PACK delta base")
        base = full._exact(source, 20, deadline).hex()
        full._check_oid(base)

    if end - source.tell() < 8:
        raise full.ObjectError("Truncated PACK delta member")
    return number, base, source.tell()


def _size_varint(program, extent, deadline):
    result = 0
    for shift in range(0, 28, 7):
        byte = _byte(program, extent, deadline)
        result |= (byte & 127) << shift
        if result > full.MAX_BLOB:
            break
        if not byte & 128:
            if shift and not byte:
                break
            return result
    raise full.ObjectError("Invalid PACK delta body length")


@contextmanager
def _named_part(directory, directory_fd):
    name = ".rv-delta-" + secrets.token_hex(16)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, 0o600, dir_fd=directory_fd)
    identity = full._identity(os.fstat(fd))
    try:
        with os.fdopen(fd, "w+b") as output:
            yield name, directory / name, output, identity
    finally:
        full._unlink_owned(directory_fd, name, identity)


def _identity_ok(directory, owner):
    if full._identity(directory.lstat()) != owner:
        raise full.ObjectError("Quarantine directory replaced")


def _anonymous(stack, directory, directory_fd, owner):
    _identity_ok(directory, owner)
    file = stack.enter_context(tempfile.TemporaryFile(mode="w+b", buffering=0, dir=directory))
    info = os.fstat(file.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink
            or info.st_dev != os.fstat(directory_fd).st_dev):
        raise full.ObjectError("Unsafe anonymous delta program spool")
    _identity_ok(directory, owner)
    return file


def _copy_program(source, target, size, deadline):
    if not 2 <= size <= MAX_PROGRAM:
        raise full.ObjectError("Invalid PACK delta program interval")
    left = size
    while left:
        data = full._exact(source, min(full.CHUNK, left), deadline)
        full._write(target, data, deadline)
        left -= len(data)


def _native_delta(program, raw_base, expected, target, accept, deadline):
    program.seek(0)
    full._time(deadline)
    with subprocess.Popen([str(DELTASTREAM), "--apply", str(raw_base), str(expected), str(target)],
                          stdin=program, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          close_fds=True) as process:
        try:
            remaining = target
            with selectors.DefaultSelector() as selector:
                fd = process.stdout.fileno()
                selector.register(fd, selectors.EVENT_READ)
                while True:
                    if not selector.select(full._time(deadline)):
                        raise full.ObjectError("Native delta work deadline")
                    data = os.read(fd, min(full.CHUNK, remaining + 1))
                    if not data:
                        break
                    if len(data) > remaining:
                        raise full.ObjectError("Native delta exceeded target length")
                    remaining -= len(data)
                    accept(data)
            try:
                status = process.wait(timeout=full._time(deadline))
            except subprocess.TimeoutExpired:
                raise full.ObjectError("Native delta work deadline") from None
            if status or remaining:
                raise full.ObjectError("Native delta program rejected")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def _resolve(delta, program, base, directory, directory_fd, owner, objects, installed, deadline):
    typ, size = base.typ, delta.target_size
    if base.size != delta.base_size or size > full._size_limit(typ):
        raise full.ObjectError("PACK delta size/type mismatch")
    with _named_part(directory, directory_fd) as (_, raw, raw_file, raw_ident):
        def header(actual_type, actual_size):
            if (actual_type, actual_size) != (base.typ, base.size):
                raise full.ObjectError("PACK delta base framing mismatch")

        # Do not expose a path until the entire canonical base (including its
        # SHA-1 Git identity) is revalidated and its raw contents are flushed.
        full._read_loose(base.path, base.oid, header=header,
                         accept=lambda data: full._write(raw_file, data, deadline), deadline=deadline)
        raw_file.flush()
        _identity_ok(directory, owner)
        mode = os.stat(raw.name, dir_fd=directory_fd, follow_symlinks=False)
        if full._identity(mode) != raw_ident or mode.st_nlink != 1 or mode.st_size != base.size:
            raise full.ObjectError("Quarantine base replaced")
        with _named_part(directory, directory_fd) as (part, _, dest, ident):
            digest = hashlib.sha1(usedforsecurity=False)
            codec = zlib.compressobj(1)
            compressed_size = 0

            def encoded(data):
                nonlocal compressed_size
                compressed_size += len(data)
                if compressed_size > full.MAX_MEMBER:
                    raise full.ObjectError("Staged loose object exceeds size limit")
                full._write(dest, data, deadline)

            def accept(data):
                digest.update(data)
                encoded(codec.compress(data))

            accept(typ + b" " + str(size).encode("ascii") + b"\0")
            _native_delta(program, raw, base.size, size, accept, deadline)
            encoded(codec.flush())
            dest.flush()
            os.fsync(dest.fileno())
            full._time(deadline)
            oid = digest.hexdigest()
            full._check_oid(oid)
            if oid in objects:
                raise full.ObjectError("Duplicate object in PACK")
            _identity_ok(directory, owner)
            os.link(part, oid, src_dir_fd=directory_fd, dst_dir_fd=directory_fd, follow_symlinks=False)
            installed.append((oid, ident))
            return full.Object(oid, typ, size, directory / oid, delta.crc)


def _scan(source, start, end, directory, directory_fd, owner, objects, installed, deadline,
          external_base, max_objects):
    source.seek(start)
    magic, version, count = struct.unpack("!4sII", full._exact(source, 12, deadline))
    if magic != b"PACK" or version != 2 or count > max_objects:
        raise full.ObjectError("PACK format or object count limit")
    full._pack_digest(source, start, end, deadline)

    pos, entries_end = start + 12, end - 20
    offsets, offset_oids, depths = set(), {}, {}
    total, programs_total = 0, 0
    borrowed, tried = {}, set()
    borrowed_bytes = materialized = checks = 0
    active, programs, stored_bytes = None, None, 0

    def add_size(size):
        nonlocal total
        total += size
        if total > full.MAX_PAYLOAD:
            raise full.ObjectError("PACK uncompressed budget")

    def budget_check():
        nonlocal checks
        checks += 1
        if checks > MAX_RESOLUTION_CHECKS:
            raise full.ObjectError("PACK delta resolution work budget")

    def reset_active():
        active.seek(0)
        active.truncate(0)

    def finish(delta, *, stored=None, borrowed_base=None):
        nonlocal materialized
        budget_check()
        if borrowed_base is None:
            oid = offset_oids.get(delta.base) if isinstance(delta.base, int) else delta.base
            base = objects.get(oid)
            if base is None:
                return False
            depth = depths[oid] + 1
        else:
            base = borrowed_base
            depth = 1  # Canonical loose object; no external delta chain.
        if depth > MAX_DEPTH:
            raise full.ObjectError("PACK delta chain depth limit")
        if external_base is not None or max_objects == full.EXTENDED_MAX_OBJECTS:
            materialized += base.size
            if materialized > MAX_MATERIALIZED_BASE_BYTES:
                raise full.ObjectError("PACK delta raw base work budget")
        if stored is not None:
            if stored.program_start < 0 or stored.program_start + stored.program_size > stored_bytes:
                raise full.ObjectError("Invalid PACK delta program interval")
            # The guest receives just this program and must observe EOF. Do
            # not pass a shared descriptor with the next program as a suffix.
            reset_active()
            programs.seek(stored.program_start)
            _copy_program(programs, active, stored.program_size, deadline)
        item = _resolve(delta, active, base, directory, directory_fd, owner, objects, installed, deadline)
        if item.oid in borrowed:
            # At the in-pack fixed point, the result identity of an unresolved
            # delta is still unknown. Refuse a late in-pack recreation of an
            # OID already borrowed rather than accepting ambiguous provenance.
            raise full.ObjectError("Ambiguous in-pack and borrowed delta base")
        objects[item.oid] = item
        offset_oids[delta.offset] = item.oid
        depths[item.oid] = depth
        return True

    def borrow_one(pending):
        nonlocal borrowed_bytes
        # Resolve one edge at a time, then return to the in-pack fixed point.
        # An OFS lookup has no external interpretation, even if unresolved.
        for index, row in enumerate(pending):
            budget_check()
            delta = row.delta
            if isinstance(delta.base, str) and delta.base in borrowed:
                finish(delta, stored=row, borrowed_base=borrowed[delta.base])
                return index
        for index, row in enumerate(pending):
            budget_check()
            delta = row.delta
            oid = delta.base
            if not isinstance(oid, str) or oid in tried:
                continue
            if len(borrowed) >= MAX_EXTERNAL_BASES:
                raise full.ObjectError("PACK external delta base count budget")
            if len(tried) >= MAX_EXTERNAL_LOOKUPS:
                raise full.ObjectError("PACK external delta lookup budget")
            tried.add(oid)
            full._time(deadline)
            try:
                base = external_base(oid)
            except PermissionError:
                raise _BaseAuthorizationChanged from None
            full._time(deadline)
            if base is None:
                continue
            if (not isinstance(base, full.Object) or base.oid != oid
                    or not isinstance(base.typ, bytes) or base.typ not in full.TYPES
                    or type(base.size) is not int or not 0 <= base.size <= full._size_limit(base.typ)
                    or not isinstance(base.path, Path) or not base.path.is_absolute()):
                raise full.ObjectError("Invalid trusted PACK delta base record")
            borrowed_bytes += base.size
            if borrowed_bytes > MAX_EXTERNAL_BYTES:
                raise full.ObjectError("PACK external delta base byte budget")
            borrowed[oid] = base
            finish(delta, stored=row, borrowed_base=base)
            return index
        return None

    # One reusable exact input file and, only if a dependency must wait, one
    # aggregate anonymous spool. No descriptor per pending OFS/REF record.
    pending = []
    with ExitStack() as stack:
        for _ in range(count):
            source.seek(pos)
            first = _byte(source, entries_end, deadline)
            offset = pos
            if ((first >> 4) & 7) not in (6, 7):
                typ, size, body_start = full._entry(source, pos, entries_end, deadline)
                add_size(size)
                pos = full._stage_entry(source, pos, body_start, entries_end, typ, size, directory,
                                        directory_fd, owner, objects, installed, deadline)
                oid, _ = installed[-1]
                offset_oids[offset] = oid
                depths[oid] = 0
            else:
                number, base, body_start = _delta_header(source, first, pos, entries_end, offsets, deadline)
                programs_total += number
                if programs_total > MAX_PROGRAM_TOTAL:
                    raise full.ObjectError("PACK aggregate delta program budget")
                if active is None:
                    active = _anonymous(stack, directory, directory_fd, owner)
                else:
                    reset_active()
                consumed = full._decode_member(source, body_start, number,
                                               lambda data: full._write(active, data, deadline), deadline)
                pos = body_start + consumed
                if pos > entries_end:
                    raise full.ObjectError("Member overlapped PACK trailer")
                if active.tell() != number:
                    raise full.ObjectError("PACK delta program length mismatch")
                active.seek(0)
                base_size = _size_varint(active, number, deadline)
                result_size = _size_varint(active, number, deadline)
                add_size(result_size)
                crc = full._entry_crc(source, offset, pos, deadline)
                delta = _Delta(offset, base, base_size, result_size, crc)
                if not finish(delta):
                    if programs is None:
                        programs = _anonymous(stack, directory, directory_fd, owner)
                    if stored_bytes + number > MAX_PROGRAM_TOTAL:
                        raise full.ObjectError("PACK pending delta program budget")
                    programs.seek(stored_bytes)
                    active.seek(0)
                    _copy_program(active, programs, number, deadline)
                    pending.append(_Pending(delta, stored_bytes, number))
                    stored_bytes += number
            offsets.add(offset)

        if pos != entries_end:
            raise full.ObjectError("Unclaimed PACK bytes")
        while pending:
            full._time(deadline)
            waiting = [row for row in pending if not finish(row.delta, stored=row)]
            if len(waiting) == len(pending):
                index = borrow_one(waiting) if external_base is not None else None
                if index is None:
                    raise full.UnsupportedDelta("PACK delta base absent or unresolved")
                del waiting[index]
            pending = waiting


def stage_pack(pack_file, quarantine: Path, *, deadline: float, external_base=None,
               max_objects=None) -> dict[str, full.Object]:
    """Stage only PACK entries; leave nothing installed on refusal.

    `external_base(oid)` is an optional live, caller-scoped resolver that
    returns a verified same-repository loose Object or None, never a path
    received over the wire. The caller must keep its guard and resolver
    context valid for the duration of this call. No borrowed base is returned.
    A non-default record cap is selected by the trusted, pinned repo caller.
    """
    full._time(deadline)
    max_objects = full._intake_limit(max_objects)
    if external_base is not None and not callable(external_base):
        raise full.ObjectError("Missing callable PACK delta base resolver")
    deadline = min(deadline, time.monotonic() + MAX_WORK_SECONDS)
    objects, installed = {}, []
    try:
        with full._quarantine(quarantine) as (directory, directory_fd, owner):
            try:
                with full._pack_source(pack_file, directory, deadline) as (source, start, end):
                    _scan(source, start, end, directory, directory_fd, owner, objects, installed,
                          deadline, external_base, max_objects)
                    _identity_ok(directory, owner)
                    os.fsync(directory_fd)
                    full._time(deadline)
            except BaseException:
                for name, identity in reversed(installed):
                    full._unlink_owned(directory_fd, name, identity)
                raise
    except _BaseAuthorizationChanged:
        # A live authorization change is not a malformed Git object.
        raise PermissionError("Thin delta base authorization changed") from None
    except OSError:
        # Neither a raw staging path, an OID, nor native stderr becomes an
        # application error. The containing quarantine is private and scoped.
        raise full.ObjectError("PACK delta staging I/O failed") from None
    return objects
