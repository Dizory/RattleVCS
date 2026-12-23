"""Offline stock Git and native fixture checks for bounded Large Git intake."""
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import forge_large_delta as delta
import forge_large_objects as full
from test_forge_large_delta import _literal_program, _member, _offset, _oid
from test_forge_large_objects import GIT, fixture_pack, git, indexed_crcs, pack_entry


def _deadline():
    return time.monotonic() + 60


def _pending(base, count):
    body = bytes.fromhex(_oid(b"blob", base))
    targets = [f"Ordinary forward REF fixture {j:03} ".encode() + b"." * (j % 71) for j in range(count)]
    return [_member(7, body, _literal_program(base, row)) for row in targets], targets


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-import-unit-"))).resolve()

    def _q(self, name):
        q = self.home/name
        q.mkdir(mode=0o700)
        return q

    @contextmanager
    def _observe_programs(self):
        opened = []
        original = delta._anonymous

        def observe(*args, **kwargs):
            result = original(*args, **kwargs)
            opened.append(result)
            info = os.fstat(result.fileno())
            self.assertEqual(info.st_nlink, 0)
            self.assertFalse(info.st_mode & 0o077)
            return result

        with patch.object(delta, "_anonymous", side_effect=observe):
            yield opened
        self.assertTrue(all(f.closed for f in opened))

    def test_exact_default_128_classic_and_only_two_trusted_limits(self):
        rows = [pack_entry(b"blob", f"Classic bounded object {i}".encode()) for i in range(129)]
        for stager in (full.stage_pack, delta.stage_pack):
            q = self._q(stager.__module__)
            ok = stager(io.BytesIO(fixture_pack(rows[:-1])), q, deadline=_deadline())
            self.assertEqual(len(ok), 128)
            for record in ok.values():
                record.path.unlink()
            with patch.object(full, "_decode_member", side_effect=AssertionError("not a supported count")):
                for options in ({}, {"max_objects":full.MAX_OBJECTS}):
                    with self.assertRaisesRegex(full.ObjectError, "object count"):
                        stager(io.BytesIO(fixture_pack(rows)), q, deadline=_deadline(), **options)
                    self.assertEqual(list(q.iterdir()), [])
                for invalid in (False, True, 0, 127, 129, 513, -1, 512.0, "512", []):
                    with self.subTest(stager=stager.__module__, invalid=invalid):
                        with self.assertRaisesRegex(full.ObjectError, "object count limit"):
                            stager(io.BytesIO(fixture_pack(rows[:-1])), q, deadline=_deadline(), max_objects=invalid)
            self.assertEqual(list(q.iterdir()), [])

    @unittest.skipUnless(GIT, "stock Git needed for independent canonical source project packs")
    def test_exact_512_stock_source_import_and_513_refused_before_native(self):
        stock = self.home/"fixture-worktree"
        stock.mkdir()
        git(stock, "init", "-q", "--object-format=sha1", "-b", "main")
        for j in range(497):
            module = (stock/"src"/f"module{j % 12:02}")
            module.mkdir(parents=True, exist_ok=True)
            (module/f"source{j:04}.cs").write_text(
                f"namespace Synthetic.SourceModule{j % 12:02};\n"
                f"public static class Component{j:04} {{public const int Fixture = {j};}}\n")

        def commit(*amend):
            git(stock, "add", ".")
            git(stock, "-c", "user.name=Import fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "Synthetic stock source import", *amend)

        def pack(name):
            result = self.home/f"{name}.pack"
            with result.open("wb") as target:
                git(stock, "pack-objects", "--stdout", "--revs", "--window=0", input=b"HEAD\n", out=target)
            return result

        commit()
        known_blob = git(stock, "rev-parse", "HEAD:src/module00/source0000.cs").strip().decode("ascii")
        known_body = (stock/"src"/"module00"/"source0000.cs").read_bytes()
        wire = pack("boundary512")
        idx = wire.with_suffix(".idx")
        git(stock, "index-pack", "--strict", "-o", str(idx), str(wire))
        checks = indexed_crcs(idx)
        self.assertEqual(len(checks), 512)
        (stock/"src"/"module00"/"one-too-many.cs").write_text("namespace OneMore; public class Extra {}\n")
        commit("--amend")
        rejected_wire = pack("boundary513")
        with rejected_wire.open("rb") as rejected:
            self.assertEqual(struct.unpack("!4sII", rejected.read(12)), (b"PACK", 2, 513))
        for stager in (full.stage_pack, delta.stage_pack):
            q = self._q("stock-"+stager.__module__)
            with wire.open("rb", buffering=0) as source:
                staged = stager(source, q, deadline=_deadline(), max_objects=512)
                self.assertEqual(source.tell(), wire.stat().st_size)
            self.assertEqual(len(staged), 512)
            self.assertEqual({oid:item.crc32 for oid,item in staged.items()}, checks)
            item = staged[known_blob]
            self.assertEqual(full.inspect_loose(item.path, known_blob, metadata=True, deadline=_deadline()),
                             (b"blob", len(known_body), known_body))
            for obj in staged.values():
                obj.path.unlink()
            with (rejected_wire.open("rb", buffering=0) as source,
                  patch.object(full, "_decode_member", side_effect=AssertionError("over-cap native decode"))):
                with self.assertRaisesRegex(full.ObjectError, "object count"):
                    stager(source, q, deadline=_deadline(), max_objects=512)
            self.assertEqual(list(q.iterdir()), [])

    @unittest.skipUnless(GIT, "stock Git needed for independent forward-REF validation")
    def test_400_valid_waiting_ref_programs_under_local_fd_limit_two_anonymous_files(self):
        base = b"Ordinary small in-pack base for forward delta interoperability.\n"
        rows, _ = _pending(base, 400)
        wire = self.home/"forward401.pack"
        idx = wire.with_suffix(".idx")
        wire.write_bytes(fixture_pack([*rows, pack_entry(b"blob",base)]))
        git(self.home, "index-pack", "--strict", "-o", str(idx), str(wire))
        q = self._q("nested-process")
        code = r'''
import json, os, resource, sys, time
from pathlib import Path
from unittest.mock import patch
import forge_large_delta as delta
import forge_large_objects as full
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, 64), hard))
full.BLOBSTREAM = Path(sys.argv[3])
delta.DELTASTREAM = Path(sys.argv[4])
opened = []
original = delta._anonymous
def observe(*args, **kwargs):
    f = original(*args, **kwargs)
    assert os.fstat(f.fileno()).st_nlink == 0
    opened.append(f)
    return f
with patch.object(delta, "_anonymous", side_effect=observe):
    with open(sys.argv[1], "rb", buffering=0) as source:
        staged = delta.stage_pack(source, Path(sys.argv[2]), deadline=time.monotonic()+70, max_objects=512)
assert len(opened) == 2 and all(f.closed for f in opened)
print(json.dumps({oid: item.crc32 for oid, item in staged.items()}))
'''
        cmd = [sys.executable,"-B","-c",code,str(wire),str(q),str(full.BLOBSTREAM),str(delta.DELTASTREAM)]
        child = sp.run(cmd, cwd=Path(delta.__file__).resolve().parent, capture_output=True, timeout=90)
        self.assertEqual(child.returncode, 0, child.stderr.decode("utf-8","replace"))
        checks = indexed_crcs(idx)
        self.assertEqual(len(checks), 401)
        self.assertEqual(json.loads(child.stdout), checks)
        self.assertEqual(sorted(p.name for p in q.iterdir()), sorted(checks))

    def test_inline_ofs_open_just_one_file_and_truncate_each_program(self):
        base = b"Small direct OFS fixture."
        first = pack_entry(b"blob", base)
        target_one, target_two = b"longer literal " * 7 + b"L", b"tiny"
        one = _member(6, _offset(len(first)), _literal_program(base, target_one))
        two = _member(6, _offset(len(first) + len(one)), _literal_program(base, target_two))
        q = self._q("inline")
        with self._observe_programs() as opened:
            staged = delta.stage_pack(io.BytesIO(fixture_pack([first, one, two])), q, deadline=_deadline())
        self.assertEqual(len(opened), 1)
        self.assertEqual(set(staged), {_oid(b"blob", row) for row in (base, target_one, target_two)})
        for body in (target_one,target_two):
            oid=_oid(b"blob",body)
            self.assertEqual(full.inspect_loose(staged[oid].path, oid, deadline=_deadline(), metadata=True),
                             (b"blob", len(body), body))

    def test_cleanup_when_late_native_validation_fails_does_not_remove_unowned(self):
        q = self._q("cleanup")
        sentinel = q/"unowned-fixture.txt"
        sentinel.write_bytes(b"not owned by staged PACK")
        ino = sentinel.stat().st_ino
        base = b"common small base"
        pending, _ = _pending(base, 30)
        wrong = _member(7, bytes.fromhex(_oid(b"blob",base)), bytes([len(base),1,0]))
        with self._observe_programs() as opened:
            with self.assertRaisesRegex(full.ObjectError, "Native delta program rejected"):
                delta.stage_pack(io.BytesIO(fixture_pack([*pending,wrong,pack_entry(b"blob",base)])),
                                 q, deadline=_deadline(), max_objects=512)
        self.assertEqual(len(opened), 2)
        self.assertEqual({entry.name for entry in q.iterdir()}, {sentinel.name})
        self.assertEqual(sentinel.stat().st_ino, ino)
        self.assertEqual(sentinel.read_bytes(), b"not owned by staged PACK")

    def test_revoked_thin_base_and_bounded_distinct_miss_do_not_publish_anything(self):
        q = self._q("thin-cleanup")
        first = pack_entry(b"blob", b"Incoming object staged before REF")
        rows = [first]
        for j in range(3):
            dead = f"distinct missing prior fixture {j}".encode()
            rows.append(_member(7, bytes.fromhex(_oid(b"blob",dead)), _literal_program(dead, b"target")))
        def denied(oid):
            raise PermissionError("fixture revoked incoming transfer")

        with self._observe_programs() as opened:
            with self.assertRaisesRegex(PermissionError, "authorization changed"):
                delta.stage_pack(io.BytesIO(fixture_pack(rows)), q, deadline=_deadline(),
                                 max_objects=512, external_base=denied)
        self.assertEqual(len(opened), 2)
        self.assertEqual(list(q.iterdir()), [])
        with patch.object(delta, "MAX_EXTERNAL_LOOKUPS", 2), patch.object(delta, "_native_delta",
                                                                         side_effect=AssertionError("no borrowed base")):
            looked = []
            with self.assertRaisesRegex(full.ObjectError, "lookup budget"):
                delta.stage_pack(io.BytesIO(fixture_pack(rows)), q, deadline=_deadline(),
                                 max_objects=512, external_base=lambda oid: looked.append(oid))
        self.assertEqual(len(set(looked)), 2)
        self.assertEqual(list(q.iterdir()), [])

    @unittest.skipUnless(GIT, "stock Git needed to prepare real live authorization fixtures")
    def test_actual_pat_revocation_mid_thin_scan_rolls_back_first_borrowed_delta(self):
        import forge_auth as auth
        import forge_catalogue as catalogue
        import forge_git
        import forge_large_bases as bases
        import forge_large_graph as graph
        import forge_large_mode as mode
        from forge_server import make_server

        forge = self._q("forge")
        (forge/"repos").mkdir(mode=0o700)
        store = auth.Store(forge/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            store.bootstrap("owner", "Disposable owner test password")
            store.add_user("writer", "Disposable writer test password", "writer")
        catalogue.create(forge, store, "fixture")
        store.grant("fixture", "writer", "contributor")
        token_id, token = store.issue_pat("writer", "fixture", "write", 2, "Fixture write PAT")
        witness = store.authenticate_git("writer", token, "fixture")
        self.assertIsNotNone(witness)

        def authorize():
            return store.git_access("writer", witness, "fixture", True)

        repo = forge_git.repo_path(forge, "fixture")
        mode.activate(repo)
        client = self._q("stock-thin")
        git(client, "init", "-q", "--object-format=sha1", "-b", "main")
        old_a, old_b = b"First branch-reachable immutable base", b"Separate second reached object"
        (client/"a.txt").write_bytes(old_a)
        (client/"b.txt").write_bytes(old_b)
        git(client, "add", ".")
        git(client, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Synthetic authorized thin bases")
        tip = git(client, "rev-parse", "HEAD").strip().decode("ascii")
        seed = self._q("real-thin-seed")
        with tempfile.TemporaryFile(mode="w+b") as incoming:
            git(client, "pack-objects", "--stdout", "--revs", "--window=0", input=b"HEAD\n", out=incoming)
            incoming.seek(0)
            staged = full.stage_pack(incoming, seed, deadline=_deadline())
            graph.receive(repo, graph.ZERO, tip, staged, deadline=_deadline(), authorize=authorize)
        q = self._q("actual-revocation")
        requested, observed_first = [], []
        new_a, new_b = b"First candidate", b"Second candidate"
        records = [_member(7, bytes.fromhex(_oid(b"blob",old)), _literal_program(old,new))
                   for old,new in ((old_a,new_a),(old_b,new_b))]
        service = make_server(forge, ("127.0.0.1", 0), "https://git.example.invalid", stream_enabled=True)
        self.addCleanup(service.server_close)
        with (service.transaction("fixture", "writer", write=True, witness=witness),
              bases.verified_bases(repo, branches=False, deadline=_deadline(), authorize=authorize) as actual):
            def revoke_on_second_lookup(oid):
                requested.append(oid)
                if len(requested) == 2:
                    observed_first.append((q/_oid(b"blob",new_a)).is_file())
                    store.revoke_pat("writer", token_id)
                return actual(oid)

            with self._observe_programs() as opened:
                with self.assertRaises(PermissionError):
                    delta.stage_pack(io.BytesIO(fixture_pack(records)), q, deadline=_deadline(),
                                     external_base=revoke_on_second_lookup)
            self.assertEqual(len(opened), 2)
        self.assertEqual(requested, [_oid(b"blob", old_a), _oid(b"blob", old_b)])
        self.assertEqual(observed_first, [True])
        self.assertFalse(authorize())
        self.assertEqual(list(q.iterdir()), [])
        self.assertEqual(graph.tip(repo), tip)

    def test_extended_base_work_and_step_budget_fail_closed_without_changing_classic(self):
        base, result = b"same canonical base would be reused", b"Changed"
        first = pack_entry(b"blob", base)
        rows = [first, _member(6, _offset(len(first)), _literal_program(base,result))]
        q = self._q("materialization")
        with patch.object(delta,"MAX_MATERIALIZED_BASE_BYTES", len(base)-1):
            with self.assertRaisesRegex(full.ObjectError, "raw base work budget"):
                delta.stage_pack(io.BytesIO(fixture_pack(rows)), q, deadline=_deadline(), max_objects=512)
            self.assertEqual(list(q.iterdir()), [])
            accepted = delta.stage_pack(io.BytesIO(fixture_pack(rows)), q, deadline=_deadline())
        self.assertEqual(len(accepted), 2)
        for obj in accepted.values():
            obj.path.unlink()
        forward,_ = _pending(base,3)
        with patch.object(delta,"MAX_RESOLUTION_CHECKS",3):
            with self._observe_programs() as opened:
                with self.assertRaisesRegex(full.ObjectError, "resolution work budget"):
                    delta.stage_pack(io.BytesIO(fixture_pack([*forward,first])),
                                     q, deadline=_deadline(), max_objects=512)
            self.assertEqual(len(opened), 2)
        self.assertEqual(list(q.iterdir()), [])
        self.assertEqual(delta.MAX_TEMP_BYTES, 44*full.MIB)


if __name__ == "__main__":
    unittest.main()
