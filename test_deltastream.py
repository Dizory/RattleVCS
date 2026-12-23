"""Real Git pack-objects interoperability and standalone native delta limits.

Run from the release source tree with python3 -B -m unittest -v test_deltastream.
Set RV_DELTA_QEMU to an absolute qemu-x86_64 executable to test the same ELF.
Stock Git is installed only on the test host, not used by the guest.
"""
from __future__ import annotations

import filecmp
import hashlib
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parent
GUEST = ROOT / "rv-deltastream"
COMMAND = ([os.environ["RV_DELTA_QEMU"]] if os.environ.get("RV_DELTA_QEMU") else []) + [
    str(GUEST), "--apply"
]
MAX_OBJECT = 32 * 1024 * 1024
MAX_DELTA = 4 * 1024 * 1024
MAX_COMMANDS = 262_144
CHUNK = 64 * 1024


def varint(number: int) -> bytes:
    out = bytearray()
    while number >= 128:
        out.append((number & 127) | 128)
        number >>= 7
    out.append(number)
    return bytes(out)


def delta(base: int, target: int, instructions: bytes) -> bytes:
    return varint(base) + varint(target) + instructions


class DeltaStream(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rv-delta-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / "base"
        self.base.write_bytes(b"abcdef")
        self.base.chmod(0o600)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
        }

    def run_delta(self, program, base=6, target=3, *, path=None, stdout=subprocess.PIPE):
        return subprocess.run(
            COMMAND + [str(self.base if path is None else path), str(base), str(target)],
            input=program, stdout=stdout, stderr=subprocess.PIPE, timeout=20,
        )

    def assert_rejected(self, program, **kwargs):
        proc = self.run_delta(program, **kwargs)
        self.assertEqual(proc.returncode, 1, (proc.returncode, len(proc.stdout or b""), proc.stderr))

    def test_manifest_and_copy_insert_empty(self):
        manifest = (ROOT / "rv-deltastream.sha256").read_text().split()
        self.assertEqual(manifest, [hashlib.sha256(GUEST.read_bytes()).hexdigest(), GUEST.name])
        # Copy tail first, then insert, then copy beginning.  Only stock stdin
        # delta bytecode and raw base bytes cross the guest interface.
        got = self.run_delta(delta(6, 8, b"\x91\x03\x03\x02XY\x90\x03"), target=8)
        self.assertEqual((got.returncode, got.stdout), (0, b"defXYabc"), got.stderr)
        self.base.write_bytes(b"")
        for program, target, expected in ((delta(0, 0, b""), 0, b""),
                                          (delta(0, 1, b"\x01z"), 1, b"z")):
            got = self.run_delta(program, base=0, target=target)
            self.assertEqual((got.returncode, got.stdout), (0, expected), got.stderr)

    def test_exact_32mib_output_and_implicit_64k_copy(self):
        # Sparse fixture tests highest legal offset and exact 32 MiB bounds
        # without requiring a 32 MiB in-memory base or target in the driver.
        with self.base.open("wb") as file:
            file.truncate(MAX_OBJECT)
            file.seek(MAX_OBJECT - 3)
            file.write(b"END")
        out = self.root / "target"
        with out.open("wb") as stream:
            # 511 * default 64KiB from offset 0 + default 64KiB offset
            # 0x01ff0000. Only offset bytes 2 and 3 are present.
            got = self.run_delta(delta(MAX_OBJECT, MAX_OBJECT, b"\x80" * 511 + b"\x8c\xff\x01"),
                                 base=MAX_OBJECT, target=MAX_OBJECT, stdout=stream)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(out.stat().st_size, MAX_OBJECT)
        with out.open("rb") as stream:
            zero = b"\0" * CHUNK
            for _ in range(511):
                self.assertEqual(stream.read(CHUNK), zero)
            self.assertEqual(stream.read(CHUNK), zero[:-3] + b"END")
            self.assertEqual(stream.read(1), b"")
        self.assert_rejected(delta(MAX_OBJECT, MAX_OBJECT + 1, b""),
                             base=MAX_OBJECT, target=MAX_OBJECT + 1)

    def test_bad_program_and_private_base(self):
        programs = (
            b"", b"\x86", b"\x86\x00\x03\x90\x03", b"\x80" * 10,  # invalid size
            delta(5, 3, b"\x90\x03"), delta(6, 4, b"\x90\x03"),  # size mismatch
            delta(6, 3, b"\x00"), delta(6, 3, b"\x03ab"),  # bad opcode, truncated insert
            delta(6, 3, b"\x04abcd"), delta(6, 3, b"\x90"),  # overrun, missing COPY byte
            delta(6, 3, b"\x91\x05\x03"), delta(6, 3, b"\x80"),  # base bounds
            delta(6, 3, b"\x9f\xff\xff\xff\xff\x03"),  # 32-bit offset
            delta(6, 3, b"\x91\x00\x04"), delta(6, 3, b"\x90\x02"),  # output count
            delta(6, 3, b"\x90\x03\0"),  # trailing after exact target
        )
        for program in programs:
            with self.subTest(program=program.hex()):
                self.assert_rejected(program)

        program = delta(6, 3, b"\x90\x03")
        self.assert_rejected(program, base="06")
        self.assert_rejected(program, target="-3")
        self.assert_rejected(program, path=self.base.name)
        self.assert_rejected(program, path=self.root)
        symlink = self.root / "link"
        symlink.symlink_to(self.base)
        self.assert_rejected(program, path=symlink)
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        self.assert_rejected(program, path=fifo)
        hardlink = self.root / "hardlink"
        hardlink.hardlink_to(self.base)
        self.assert_rejected(program)
        hardlink.unlink()
        self.base.chmod(0o640)
        self.assert_rejected(program)
        self.base.chmod(0o600)
        self.base.write_bytes(b"abcde")
        self.assert_rejected(program)

    def test_exact_instruction_and_wire_budgets(self):
        # The first allowed byte over each ceiling must not slip through.
        ok = b"\x01x" * MAX_COMMANDS
        got = self.run_delta(delta(6, MAX_COMMANDS, ok), target=MAX_COMMANDS)
        self.assertEqual((got.returncode, got.stdout), (0, b"x" * MAX_COMMANDS), got.stderr)
        self.assert_rejected(delta(6, MAX_COMMANDS + 1, ok + b"\x01x"),
                             target=MAX_COMMANDS + 1, stdout=subprocess.DEVNULL)

        # One base-size varint byte and four target-size bytes; the target
        # is between 2**21 and 2**22. Make command
        # bodies and header total exactly the 4 MiB program cap.
        header_bytes = 5
        full, last = divmod(MAX_DELTA - header_bytes, 128)
        self.assertGreater(last, 1)
        body = (b"\x7f" + b"z" * 127) * full + bytes([last - 1]) + b"z" * (last - 1)
        target = 127 * full + last - 1
        exact = delta(6, target, body)
        self.assertEqual(len(exact), MAX_DELTA)
        proc = self.run_delta(exact, target=target, stdout=subprocess.DEVNULL)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assert_rejected(exact + b"\0", target=target, stdout=subprocess.DEVNULL)
        # One more byte physically inside the last instruction, not trailing.
        longer = body[:full * 128] + bytes([last]) + b"z" * last
        self.assert_rejected(delta(6, target + 1, longer), target=target + 1,
                             stdout=subprocess.DEVNULL)

    def stock(self, *args, **kwargs):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], env=self.env, check=True,
            stderr=subprocess.PIPE, timeout=45, **kwargs
        )

    def entry(self, pack: Path, offset: int) -> tuple[int, bytes]:
        # Read back the exact zlib table entry selected by stock verify-pack;
        # this driver is not installed with the production guest.
        with pack.open("rb") as f:
            f.seek(offset)
            b = f.read(1)[0]
            kind = (b >> 4) & 7
            size = b & 15
            shift = 4
            while b & 128:
                b = f.read(1)[0]
                size |= (b & 127) << shift
                shift += 7
            self.assertLessEqual(size, MAX_DELTA)
            if kind == 6:
                b = f.read(1)[0]
                while b & 128:
                    b = f.read(1)[0]
            else:
                self.assertEqual(kind, 7)
                self.assertEqual(len(f.read(20)), 20)
            member = zlib.decompressobj()
            out = bytearray()
            while not member.eof:
                chunk = f.read(CHUNK)
                self.assertTrue(chunk)
                out.extend(member.decompress(chunk))
                self.assertLessEqual(len(out), MAX_DELTA)
            self.assertEqual(len(out), size)
            return kind, bytes(out)

    def test_stock_git_packs_offset_and_oid_delta_corpus(self):
        self.stock("init", "--object-format=sha1", "-q")
        rng = random.Random(16024)
        sources = {}
        pairs = {}
        inputs = bytearray()
        for size in (2_031, 65_603, 2 * 1024 * 1024, 24 * 1024 * 1024):
            seed = rng.randbytes(size)
            # Unequal insert lengths and changes at distant offsets; use
            # random source data so the 24 MiB fixture requires actual reads.
            changed = bytearray(seed)
            changed[37:49] = b"rattle"
            changed[size // 2:size // 2 + 11] = b"changed at middle"
            changed[-19:-7] = b"changed tail"
            for variant, contents in enumerate((seed, changed)):
                name = f"model-{size}.bin"
                oid = self.stock("hash-object", "-w", "--stdin", input=contents,
                                 stdout=subprocess.PIPE).stdout.decode("ascii").strip()
                self.assertRegex(oid, r"^[0-9a-f]{40}$")
                inputs.extend(f"{oid} {name}\n".encode("ascii"))
                sources[oid] = len(contents)
                if variant == 0:
                    previous = oid
                else:
                    pairs[oid], pairs[previous] = previous, oid
        for expected_kind in (6, 7):
            with self.subTest(entry_type=expected_kind):
                pack = self.root / f"kind-{expected_kind}.pack"
                args = ["pack-objects", "--stdout", "--window=10", "--depth=10",
                        "--compression=1", "--threads=1"]
                if expected_kind == 6:
                    args.append("--delta-base-offset")
                with pack.open("wb") as f:
                    self.stock(*args, input=inputs, stdout=f)
                self.stock("index-pack", "--strict", str(pack), stdout=subprocess.DEVNULL)
                index = pack.with_suffix(".idx")
                listing = self.stock("verify-pack", "-v", str(index),
                                     stdout=subprocess.PIPE).stdout.decode("ascii")
                measured = []
                for line in listing.splitlines():
                    fields = line.split()
                    if len(fields) != 7 or not re.fullmatch(r"[a-f0-9]{40}", fields[0]):
                        continue
                    target_oid, base_oid = fields[0], fields[6]
                    self.assertEqual(pairs[target_oid], base_oid)
                    kind, instructions = self.entry(pack, int(fields[4]))
                    self.assertEqual(expected_kind, kind)
                    with self.base.open("wb") as raw:
                        self.stock("cat-file", "blob", base_oid, stdout=raw)
                    actual = self.root / "actual"
                    expected = self.root / "expected"
                    with actual.open("wb") as raw:
                        result = self.run_delta(instructions, base=sources[base_oid],
                                                target=sources[target_oid], stdout=raw)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    with expected.open("wb") as raw:
                        self.stock("cat-file", "blob", target_oid, stdout=raw)
                    self.assertEqual(actual.stat().st_size, sources[target_oid])
                    self.assertTrue(filecmp.cmp(actual, expected, shallow=False))
                    measured.append(sources[target_oid])
                self.assertEqual(len(measured), 4, listing)
                self.assertGreaterEqual(max(measured), 24 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
