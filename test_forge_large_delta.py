"""Offline stock Git and native Rattle compatibility for self-contained deltas."""
import hashlib
import io
import os
from pathlib import Path
import random
import tempfile
import time
import unittest
from unittest.mock import patch
import zlib

import forge_large_delta as delta
import forge_large_objects as full
from test_forge_large_objects import (
    GIT, fixture_pack, git, indexed_crcs, loose_id, loose_payload, pack_entry,
)


def _entry_header(kind, length):
    byte = (kind << 4) | (length & 15)
    out = bytearray()
    length >>= 4
    while length:
        out.append(byte | 128)
        byte = length & 127
        length >>= 7
    out.append(byte)
    return bytes(out)


def _varint(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def _offset(value):
    out = [value & 127]
    while value >= 128:
        value = (value >> 7) - 1
        out.append((value & 127) | 128)
    return bytes(reversed(out))


def _literal_program(base, target):
    bits = _varint(len(base)) + _varint(len(target))
    for pos in range(0, len(target), 127):
        item = target[pos:pos + 127]
        bits += bytes([len(item)]) + item
    return bits


def _member(kind, reference, program):
    return _entry_header(kind, len(program)) + reference + zlib.compress(program)


def _oid(typ, body):
    return loose_id(loose_payload(typ, body))


class LargeDeltaTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix="rv-large-delta-fixture-")
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.q = self.root / "quarantine"
        self.q.mkdir(mode=0o700)

    def decode(self, rows, *, deadline=None, count=None):
        return delta.stage_pack(io.BytesIO(fixture_pack(rows, count=count)), self.q,
                                deadline=deadline if deadline is not None else time.monotonic() + 40)

    def rejected(self, rows, text=None, *, existing=(), exception=full.ObjectError, **kw):
        if text:
            with self.assertRaisesRegex(exception, text):
                self.decode(rows, **kw)
        else:
            with self.assertRaises(exception):
                self.decode(rows, **kw)
        self.assertEqual(sorted(path.name for path in self.q.iterdir()), sorted(existing))

    @unittest.skipUnless(GIT, "stock Git needed to generate and verify delta entries")
    def test_stock_ref_and_ofs_packs_match_index_crc_and_large_blob_content(self):
        client = self.root / "source.git"
        git(self.root, "init", "-q", "--bare", "--object-format=sha1", "--initial-branch=main", str(client))
        rng = random.Random(1601)
        base = rng.randbytes(18 * full.MIB)
        variants = [base, base[:9 * full.MIB] + b"Different area of an 18 MiB fixture."
                    + base[9 * full.MIB + len(b"Different area of an 18 MiB fixture."):]]
        names = [git(client, "hash-object", "-w", "--stdin", input=raw).strip() for raw in variants]
        for kind, flags in ((6, ["--delta-base-offset"]), (7, [])):
            with self.subTest(kind=kind):
                wire = self.root / f"{kind}.pack"
                index = wire.with_suffix(".idx")
                with wire.open("wb") as target:
                    git(client, "pack-objects", "--stdout", "--window=8", "--depth=8", *flags,
                        input=b"\n".join(names) + b"\n", out=target)
                git(client, "index-pack", "--strict", "-o", str(index), str(wire))
                report = git(client, "verify-pack", "-v", str(index))
                entry_offsets = [int(fields[4]) for line in report.splitlines()
                                 if len(fields := line.split()) in (5, 7) and fields[0] in names]
                with wire.open("rb", buffering=0) as source:
                    seen = []
                    for offset in entry_offsets:
                        source.seek(offset)
                        seen.append((source.read(1)[0] >> 4) & 7)
                    self.assertEqual(set(seen), {3, kind}, report.decode("ascii"))
                    source.seek(0)
                    staged = delta.stage_pack(source, self.q, deadline=time.monotonic() + 60)
                    self.assertEqual(source.tell(), wire.stat().st_size)
                self.assertEqual(indexed_crcs(index), {oid: obj.crc32 for oid, obj in staged.items()})
                self.assertEqual({name.decode("ascii") for name in names}, set(staged))
                self.assertEqual({path.name for path in self.q.iterdir()}, set(staged))
                for oid, raw in zip(names, variants):
                    obj = staged[oid.decode("ascii")]
                    digest = hashlib.sha256()
                    self.assertEqual((b"blob", len(raw)), full._read_loose(
                        obj.path, obj.oid, header=lambda *_: None, accept=digest.update,
                        deadline=time.monotonic() + 20))
                    self.assertEqual(digest.digest(), hashlib.sha256(raw).digest())
                    obj.path.unlink()

    @unittest.skipUnless(GIT, "stock Git needed to verify forward REF compatibility")
    def test_forward_ref_with_pending_ofs_and_nonzero_pack_origin(self):
        base, medium, last = b"base", b"first derived", b"second derived"
        first = _member(7, bytes.fromhex(_oid(b"blob", base)), _literal_program(base, medium))
        second = _member(6, _offset(len(first)), _literal_program(medium, last))
        raw = fixture_pack([first, second, pack_entry(b"blob", base)])
        source_file = self.root / "prefix"
        wire = self.root / "forward.pack"
        idx = wire.with_suffix(".idx")
        wire.write_bytes(raw)
        git(self.root, "index-pack", "--strict", "-o", str(idx), str(wire))
        prefix = b"ordinary prefix preceding PACK\n"
        source_file.write_bytes(prefix + raw)
        with source_file.open("rb", buffering=0) as source:
            source.seek(len(prefix))
            rows = delta.stage_pack(source, self.q, deadline=time.monotonic() + 40)
            self.assertEqual(source.tell(), source_file.stat().st_size)
        self.assertEqual(indexed_crcs(idx), {oid: obj.crc32 for oid, obj in rows.items()})
        for body in (base, medium, last):
            oid = _oid(b"blob", body)
            self.assertEqual(full.inspect_loose(rows[oid].path, oid, metadata=True,
                                                deadline=time.monotonic() + 4), (b"blob", len(body), body))

    def test_zero_result_and_type_inheritance(self):
        body = b"100644 fixture\0" + b"x" * 20
        first = pack_entry(b"tree", body)
        rows = self.decode([first, _member(6, _offset(len(first)), _literal_program(body, b""))])
        oid = _oid(b"tree", b"")
        self.assertEqual(full.inspect_loose(rows[oid].path, oid, metadata=True,
                                           deadline=time.monotonic() + 10), (b"tree", 0, b""))

    def test_full_only_uses_released_staging_not_delta_guest(self):
        blob = pack_entry(b"blob", b"full-only baseline")
        with patch.object(delta, "_native_delta", side_effect=AssertionError("not a delta")):
            staged = self.decode([blob])
        self.assertEqual(len(staged), 1)
        expected = next(iter(staged.values()))
        self.assertEqual(expected.crc32, zlib.crc32(blob))

    def test_invalid_ofs_missing_expected_base_and_same_oid_leave_no_output(self):
        base = b"abcdef"
        first = pack_entry(b"blob", base)
        later = b"changed"
        valid = _literal_program(base, later)
        cases = [
            ([first, _member(6, _offset(len(first) - 1), valid)], "base offset"),
            ([first, _member(6, b"\0", valid)], "base offset"),
            ([first, _member(6, _offset(len(first)), _literal_program(b"wrong size", later))], "size/type"),
            ([first, _member(6, _offset(len(first)), _literal_program(base, base))], "Duplicate"),
            ([first, _member(6, _offset(len(first)), _varint(len(base)) + b"\x01\x00")], "native delta"),
        ]
        for rows, why in cases:
            with self.subTest(why=why), self.assertRaisesRegex(full.ObjectError, "(?i)" + why):
                try:
                    self.decode(rows)
                finally:
                    self.assertEqual(list(self.q.iterdir()), [])

    def test_thin_bases_not_resolved_from_quarantine_or_other_files(self):
        base = b"Deliberately not in this PACK."
        oid = _oid(b"blob", base)
        leftover = self.q / oid
        leftover.write_bytes(zlib.compress(loose_payload(b"blob", base)))
        other = self.root / "some-other-static-object"
        other.write_bytes(base)
        unrelated = pack_entry(b"blob", b"An included object.")
        compare = leftover.read_bytes()
        rows = [unrelated, _member(7, bytes.fromhex(oid), _literal_program(base, b"not delivered"))]
        self.rejected(rows, "absent or unresolved", existing=(oid,), exception=full.UnsupportedDelta)
        self.assertEqual(leftover.read_bytes(), compare)
        self.assertEqual(other.read_bytes(), base)

    def test_pack_integrity_is_checked_before_either_native_guest(self):
        first = pack_entry(b"blob", b"fixture")
        second = _member(6, _offset(len(first)), _literal_program(b"fixture", b"new fixture"))
        packed = fixture_pack([first, second])
        malformed = packed[:-1] + bytes([packed[-1] ^ 1])
        with patch.object(full, "_decode_member", side_effect=AssertionError("premature native work")):
            with self.assertRaisesRegex(full.ObjectError, "PACK trailer"):
                delta.stage_pack(io.BytesIO(malformed), self.q, deadline=time.monotonic() + 10)
        self.assertEqual(list(self.q.iterdir()), [])

    def test_depth_and_program_resolved_limits(self):
        initial = b"fixture-chain-0"
        rows = [pack_entry(b"blob", initial)]
        previous = initial
        for depth in range(1, delta.MAX_DEPTH + 2):
            current = f"fixture-chain-{depth}".encode()
            rows.append(_member(6, _offset(len(rows[-1])), _literal_program(previous, current)))
            previous = current
        staged = self.decode(rows[:-1])
        self.assertEqual(len(staged), 1 + delta.MAX_DEPTH)
        for obj in staged.values():
            obj.path.unlink()
        self.rejected(rows, "chain depth")
        self.rejected([rows[0], _entry_header(6, delta.MAX_PROGRAM + 1) + b"ignored bytes"], "program size")
        with patch.object(delta, "MAX_PROGRAM_TOTAL", 20):
            self.rejected(rows[:3], "aggregate")
        with patch.object(full, "MAX_PAYLOAD", 24):
            self.rejected(rows[:2], "uncompressed budget")
        with patch.object(full, "MAX_OBJECTS", 1):
            self.rejected(rows[:2], "object count")
        self.rejected(rows[:2], "deadline", deadline=time.monotonic() - 1)

    def test_native_stdout_is_provisional_and_process_deadline_is_bounded(self):
        fake = self.root / "native-fixture"
        base = b"one"
        first = pack_entry(b"blob", base)
        second = _member(6, _offset(len(first)), _literal_program(base, b"xy"))
        with patch.object(delta, "DELTASTREAM", fake):
            for code, why in (
                ("printf xy; exit 1", "Native delta program rejected"),
                ("printf x; exit 0", "Native delta program rejected"),
                ("printf xyz; exit 0", "exceeded target length"),
            ):
                fake.write_text("#!/bin/sh\n" + code + "\n")
                fake.chmod(0o700)
                with self.subTest(code=code):
                    self.rejected([first, second], why)
            fake.write_text("#!/bin/sh\nexec /bin/sleep 20\n")
            program = tempfile.TemporaryFile(dir=self.q)
            self.addCleanup(program.close)
            program.write(_literal_program(base, b"xy"))
            start = time.monotonic()
            with self.assertRaisesRegex(full.ObjectError, "deadline"):
                delta._native_delta(program, self.root / "synthetic-base", len(base), 2,
                                    lambda _: None, start + 0.3)
            self.assertLess(time.monotonic() - start, 3)
        self.assertEqual(list(self.q.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
