"""Scoped native thin REF_DELTA, tested with stock Git and private fixtures."""
from dataclasses import replace
import hashlib
import io
from pathlib import Path
import random
import struct
import tempfile
import time
import unittest
from unittest.mock import patch
import zlib

import forge_large_delta as delta
import forge_large_objects as full
from test_forge_large_delta import _literal_program, _member, _offset, _oid
from test_forge_large_objects import GIT, fixture_pack, git, indexed_crcs, loose_payload, pack_entry


class ThinDeltaTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-thin-test-")))
        self.quarantine = self.root / "quarantine"
        self.quarantine.mkdir(mode=0o700)
        self.bases = self.root / "bases"
        self.bases.mkdir(mode=0o700)
        self.lookup_calls = []

    def external(self, data, typ=b"blob"):
        oid = _oid(typ, data)
        path = self.bases / oid
        path.write_bytes(zlib.compress(loose_payload(typ, data)))
        path.chmod(0o600)
        return full.Object(oid, typ, len(data), path, 0)

    def decode(self, rows, available=None):
        def lookup(oid):
            self.lookup_calls.append(oid)
            return available(oid) if callable(available) else available.get(oid)

        return delta.stage_pack(io.BytesIO(fixture_pack(rows)), self.quarantine,
                                deadline=time.monotonic() + 30,
                                external_base=lookup if available is not None else None)

    def reject(self, rows, available, detail, failure=full.ObjectError):
        with self.assertRaisesRegex(failure, detail):
            self.decode(rows, available)
        self.assertEqual(list(self.quarantine.iterdir()), [])

    def recover(self, staged, body, typ=b"blob"):
        oid = _oid(typ, body)
        obj = staged[oid]
        self.assertEqual(full.inspect_loose(obj.path, oid, metadata=True, deadline=time.monotonic() + 5),
                         (typ, len(body), body))

    def test_external_ref_then_local_ofs_and_ref_chain(self):
        raw, first, second, third = b"trusted base", b"first", b"second", b"third"
        base = self.external(raw)
        one = _member(7, bytes.fromhex(base.oid), _literal_program(raw, first))
        two = _member(6, _offset(len(one)), _literal_program(first, second))
        three = _member(7, bytes.fromhex(_oid(b"blob", second)), _literal_program(second, third))
        self.reject([one, two, three], None, "absent or unresolved", full.UnsupportedDelta)
        staged = self.decode([one, two, three], {base.oid: base})
        self.assertEqual(self.lookup_calls, [base.oid])
        self.assertEqual({obj.crc32 for obj in staged.values()}, {zlib.crc32(row) for row in (one, two, three)})
        self.assertEqual(set(staged), {_oid(b"blob", body) for body in (first, second, third)})
        self.assertEqual(set(staged), {path.name for path in self.quarantine.iterdir()})
        for body in (first, second, third):
            self.recover(staged, body)

    def test_in_pack_forward_ref_is_preferred_and_ofs_is_not_external(self):
        def forbid(_oid):
            self.fail("Looked up an external object for a valid local dependency")
        raw, second, third = b"in pack", b"second", b"third"
        original = pack_entry(b"blob", raw)
        ref = _member(7, bytes.fromhex(_oid(b"blob", raw)), _literal_program(raw, second))
        ofs = _member(6, _offset(len(ref)), _literal_program(second, third))
        staged = self.decode([ref, ofs, original], forbid)
        self.assertEqual(self.lookup_calls, [])
        for body in (raw, second, third):
            self.recover(staged, body)
        for obj in staged.values():
            obj.path.unlink()
        self.reject([_member(6, b"\x01", _literal_program(raw, second))], forbid, "base offset")
        self.assertEqual(self.lookup_calls, [])

    def test_misses_are_cached_and_denial_cleans_all_incoming(self):
        base, unrelated = self.external(b"old"), pack_entry(b"blob", b"full staged")
        missing = "a" * 40
        row = _member(7, bytes.fromhex(missing), _literal_program(b"not present", b"new"))
        one = _member(7, bytes.fromhex(base.oid), _literal_program(b"old", b"applied delta"))
        self.reject([unrelated, row, one, row], {base.oid: base}, "absent or unresolved", full.UnsupportedDelta)
        self.assertEqual(self.lookup_calls, [missing, base.oid])

        def denied(oid):
            if oid == base.oid:
                return base
            raise PermissionError("internal provider error detail")

        self.lookup_calls.clear()
        self.reject([unrelated, one, row], denied, "authorization changed", PermissionError)
        self.assertEqual(self.lookup_calls, [base.oid, missing])
        self.assertEqual({path.name for path in self.bases.iterdir()}, {base.oid})

    def test_ambiguous_provenance_duplicate_and_base_metadata_refused(self):
        raw, other = b"same borrowed object", b"second verified base"
        base, extra = self.external(raw), self.external(other)
        first = _member(7, bytes.fromhex(base.oid), _literal_program(raw, b"first result"))
        produce_base = _member(7, bytes.fromhex(extra.oid), _literal_program(other, raw))
        self.reject([first, produce_base], {base.oid: base, extra.oid: extra}, "Ambiguous")
        repeat = _member(7, bytes.fromhex(base.oid), _literal_program(raw, raw))
        self.reject([repeat], {base.oid: base}, "Ambiguous")
        self.reject([first, first], {base.oid: base}, "Duplicate object")
        self.reject([first], {base.oid: replace(base, oid=extra.oid)}, "trusted PACK delta base record")
        self.reject([first], {base.oid: replace(base, size=1)}, "size/type mismatch")
        self.reject([first], {base.oid: replace(base, typ=b"tree")}, "framing mismatch")
        raw_mismatch = self.external(b"x" * len(raw))
        self.reject([first], {base.oid: replace(base, path=raw_mismatch.path)}, "identity or OID mismatch")

    def test_external_count_bytes_and_repeated_materialization_limits(self):
        raw = [f"base {index:02d}".encode() for index in range(delta.MAX_EXTERNAL_BASES + 1)]
        bases = {obj.oid: obj for obj in map(self.external, raw)}
        rows = [_member(7, bytes.fromhex(oid), _literal_program(data, b"new " + data))
                for oid, data in zip(bases, raw)]
        accepted = self.decode(rows[:-1], bases)
        self.assertEqual(len(accepted), delta.MAX_EXTERNAL_BASES)
        for obj in accepted.values():
            obj.path.unlink()
        self.lookup_calls.clear()
        self.reject(rows, bases, "external delta base count")
        self.assertEqual(len(self.lookup_calls), delta.MAX_EXTERNAL_BASES)
        with patch.object(delta, "MAX_EXTERNAL_BYTES", 13):
            self.reject(rows[:2], bases, "external delta base byte")
        base = next(iter(bases.values()))
        repeats = [_member(7, bytes.fromhex(base.oid), _literal_program(raw[0], target))
                   for target in (b"one", b"two", b"three")]
        self.lookup_calls.clear()
        with patch.object(delta, "MAX_MATERIALIZED_BASE_BYTES", 2 * len(raw[0])):
            self.reject(repeats, bases, "raw base work")
        self.assertEqual(self.lookup_calls, [base.oid])
        # Flag off keeps the existing self-contained budget and behavior.
        with patch.object(delta, "MAX_MATERIALIZED_BASE_BYTES", 1):
            staged = self.decode([pack_entry(b"blob", raw[0]), *repeats])
            self.assertEqual(len(staged), 4)

    @unittest.skipUnless(GIT, "stock Git needed to generate and independently fix a thin pack")
    def test_stock_thin_ref_delta_changed_24mib_is_byte_exact_without_importing_base(self):
        stock, consumer = self.root / "stock", self.root / "consumer.git"
        stock.mkdir()
        git(stock, "init", "-q", "--object-format=sha1", "-b", "main")
        git(self.root, "init", "-q", "--bare", "--object-format=sha1", "-b", "main", str(consumer))
        fixture = stock / "model.step"
        rng = random.Random(18024)
        with fixture.open("wb") as file:
            for _ in range(24):
                file.write(rng.randbytes(full.MIB))

        def commit(message):
            git(stock, "add", "model.step")
            git(stock, "-c", "user.name=Forge test", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", message)
            return (git(stock, "rev-parse", "HEAD").strip(), git(stock, "rev-parse", "HEAD:model.step").strip())

        previous, base_oid = commit("before")
        with fixture.open("r+b") as file:
            for position in (10053, 12 * full.MIB + 871, 23 * full.MIB + 344):
                file.seek(position)
                file.write(b"Ordinary revised CAD file, exact size unchanged.")
        target, target_oid = commit("after")
        base_id = base_oid.decode("ascii")
        base = full.Object(base_id, b"blob", 24 * full.MIB,
                           stock / ".git" / "objects" / base_id[:2] / base_id[2:], 0)
        first, thin = self.root / "initial.pack", self.root / "thin.pack"
        with first.open("wb") as out:
            git(stock, "pack-objects", "--stdout", "--revs", "--window=0", input=previous + b"\n", out=out)
        with first.open("rb") as source:
            git(consumer, "index-pack", "--strict", "--stdin", source=source)
        with thin.open("wb") as out:
            git(stock, "pack-objects", "--stdout", "--revs", "--thin", "--window=10", "--depth=8",
                input=target + b"\n^" + previous + b"\n", out=out)
        self.assertLess(thin.stat().st_size, 64 * 1024)

        with thin.open("rb") as source:
            with self.assertRaises(full.UnsupportedDelta):
                delta.stage_pack(source, self.quarantine, deadline=time.monotonic() + 20)
        self.assertEqual(list(self.quarantine.iterdir()), [])
        with thin.open("rb") as source:
            git(consumer, "index-pack", "--strict", "--stdin", "--fix-thin", source=source)
        git(consumer, "update-ref", "refs/heads/main", target.decode("ascii"))
        git(consumer, "fsck", "--strict", "--no-dangling")
        # Identify original thin-pack objects by the new Git-side repaired
        # index that contains the candidate blob plus the one appended base.
        target_id = target_oid.decode("ascii")
        index = next(path for path in (consumer / "objects" / "pack").glob("*.idx")
                     if target_id in indexed_crcs(path))
        oracle = indexed_crcs(index)
        report = git(consumer, "verify-pack", "-v", str(index))
        row = next(fields for line in report.splitlines()
                   if len(fields := line.split()) == 7 and fields[0] == target_oid)
        self.assertEqual(row[-1], base_oid)
        with thin.open("rb", buffering=0) as source:
            magic, version, count = struct.unpack("!4sII", source.read(12))
            self.assertEqual((magic, version, count), (b"PACK", 2, 3))
            source.seek(int(row[4]))
            self.assertEqual((source.read(1)[0] >> 4) & 7, 7)
            source.seek(0)
            seen = []

            def lookup(oid):
                seen.append(oid)
                return base if oid == base_id else None

            stage = delta.stage_pack(source, self.quarantine, deadline=time.monotonic() + 40, external_base=lookup)
            self.assertEqual(source.tell(), thin.stat().st_size)
        self.assertEqual(seen, [base_id])
        self.assertEqual({k: v.crc32 for k, v in stage.items()}, {k: v for k, v in oracle.items() if k != base_id})
        self.assertNotIn(base_id, stage)
        self.assertEqual(set(stage), {path.name for path in self.quarantine.iterdir()})
        target_blob = stage[target_id]
        actual = hashlib.sha256()
        self.assertEqual(full._read_loose(target_blob.path, target_id, header=lambda *_: None,
                                         accept=actual.update, deadline=time.monotonic() + 20),
                         (b"blob", 24 * full.MIB))
        repaired = self.root / "consumer-target"
        with repaired.open("wb") as out:
            git(consumer, "cat-file", "blob", target_id, out=out)
        with repaired.open("rb") as file:
            self.assertEqual(actual.digest(), hashlib.file_digest(file, "sha256").digest())


if __name__ == "__main__":
    unittest.main()
