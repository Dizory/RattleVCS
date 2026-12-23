"""Git upload negotiation bytes and a disposable stock stateless v0/v1 oracle."""
from contextlib import contextmanager
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import threading
import unittest

import forge_large_negotiate as negotiation
import smart_http

GIT = shutil.which("git")
WANT = b"a"*40
OTHER = b"b"*40
UNKNOWN = b"c"*40
CAPABILITY = b"symref=HEAD:refs/heads/main"
FLUSH = smart_http.FLUSH
pkt = smart_http.pkt


def request(wants=(WANT,), haves=(), final=True, *, caps=()):
    rows = []
    for i, oid in enumerate(wants):
        command = b"want " + oid
        if i == 0 and caps:
            command += b" " + b" ".join(caps)
        rows.append(pkt(command + b"\n"))
    rows.append(FLUSH)
    rows.extend(pkt(b"have " + value + b"\n") for value in haves)
    if final is not None:
        rows.append(pkt(b"done\n") if final else FLUSH)
    return b"".join(rows)


def oid(number):
    return f"{number:040x}".encode("ascii")


class ParserTests(unittest.TestCase):
    def test_exact_v0_v1_request_grammar_deduplicates_but_discards_no_distinct_hint(self):
        for final in (True, False):
            with self.subTest(final=final):
                data = request((WANT, OTHER, WANT), (UNKNOWN, OTHER, UNKNOWN, WANT), final,
                               caps=(CAPABILITY,))
                parsed = negotiation.parse(data, {CAPABILITY})
                self.assertEqual(parsed, ((WANT.decode(), OTHER.decode()),
                                          (UNKNOWN.decode(), OTHER.decode(), WANT.decode()), final))
        self.assertEqual(negotiation.parse(request(), set()), ((WANT.decode(),), (), True))
        self.assertEqual(negotiation.parse(request(final=None), set()), ((WANT.decode(),), (), False))
        self.assertEqual(negotiation.parse(request(final=False), set()), ((WANT.decode(),), (), False))
        no_linefeeds = pkt(b"want "+WANT) + FLUSH + pkt(b"have "+UNKNOWN) + pkt(b"done")
        self.assertEqual(negotiation.parse(bytearray(no_linefeeds), set()), ((WANT.decode(),), (UNKNOWN.decode(),), True))

    def test_proven_prefix_is_only_nak_or_single_ack_no_sideband_or_status(self):
        self.assertEqual(negotiation.prefix(()), b"0008NAK\n")
        self.assertEqual(negotiation.prefix((WANT.decode(),)), b"0031ACK "+WANT+b"\n")
        for value in (None, [], ("a"*40,"b"*40), (b"a"*40,), ("0"*40,), ("A"*40,),
                      ("é"*40,), ("a"*39+"\n",), ("refs/heads/main",)):
            with self.subTest(value=value), self.assertRaises(negotiation.ProtocolError):
                negotiation.prefix(value)

    def test_malformed_out_of_phase_unsupported_capabilities_and_inexact_ids(self):
        first = pkt(b"want "+WANT+b"\n")
        have = pkt(b"have "+OTHER+b"\n")
        done = pkt(b"done\n")
        cases = (
            b"", b"0001", b"0002", b"0004", FLUSH, b"000gx", b"f000short",
            first, first + FLUSH + have, first + done,
            first + FLUSH + done + FLUSH, first + FLUSH + done + have,
            first + FLUSH + FLUSH + done, have + FLUSH, done,
            first + FLUSH + first + done,
            first + pkt(b"want "+OTHER+b" "+CAPABILITY+b"\n") + FLUSH + done,
            request(caps=(CAPABILITY,CAPABILITY)), request(caps=(b"multi_ack",)),
            request(caps=(b"multi_ack_detailed",)), request(caps=(b"side-band-64k",)),
            request(caps=(b"thin-pack",)), request(caps=(b"no-done",)),
            request((b"0"*40,)), request((b"A"*40,)), request((b"a"*39,)),
            request(haves=(b"0"*40,)), request(haves=(b"a"*39+b" ",)),
            request(haves=(b"a"*40+b"\r",)), request(haves=(b"a"*40+b"\t",)),
            pkt(b"want "+WANT+b" ") + FLUSH + done,
            pkt(b"shallow "+WANT+b"\n") + first + FLUSH + done,
            first + FLUSH + pkt(b"deepen 1\n") + done,
            pkt(b"command=fetch\n") + FLUSH + done,
        )
        for data in cases:
            with self.subTest(data=data[:30]), self.assertRaises(negotiation.ProtocolError):
                negotiation.parse(data, {CAPABILITY})

    def test_ack_mode_must_be_requested_and_round_always_terminates(self):
        capability = negotiation.MULTI_ACK_DETAILED
        offered = {CAPABILITY, capability}
        selected = negotiation.parse_control(
            request(haves=(WANT,), final=False, caps=(capability,)), offered)
        self.assertTrue(selected.detailed)
        self.assertFalse(selected.done)
        self.assertFalse(negotiation.parse_control(request(haves=(WANT,), final=False), offered).detailed)
        with self.assertRaises(negotiation.ProtocolError):
            negotiation.parse_control(request(caps=(capability,)), {CAPABILITY})
        for unsupported in (b"multi_ack", b"no-done", b"side-band-64k", b"thin-pack"):
            with self.subTest(unsupported=unsupported), self.assertRaises(negotiation.ProtocolError):
                negotiation.parse_control(request(caps=(unsupported,)), {unsupported})
        ack = pkt(b"ACK " + WANT + b"\n")
        nak = pkt(b"NAK\n")
        self.assertEqual(negotiation.prefix((WANT.decode(),), done=False, detailed=True),
                         pkt(b"ACK " + WANT + b" common\n") + nak)
        self.assertEqual(negotiation.prefix((WANT.decode(),), done=False, detailed=False), nak)
        self.assertEqual(negotiation.prefix((), done=False, detailed=True), nak)
        self.assertEqual(negotiation.prefix((WANT.decode(),), done=True, detailed=True), ack)

    def test_bounds_charge_duplicate_wire_tokens_and_reject_oversized_packets(self):
        all_wants = (WANT,)*negotiation.MAX_WANTS
        all_haves = (OTHER,)*negotiation.MAX_HAVES
        payload = request(all_wants, all_haves, False)
        self.assertLessEqual(len(payload), negotiation.MAX_REQUEST_BYTES)
        self.assertEqual(negotiation.parse(payload, set()), ((WANT.decode(),), (OTHER.decode(),), False))
        for data, why in (
            (request(all_wants+(WANT,),()), "wants"),
            (request((WANT,),all_haves+(OTHER,),False), "haves"),
            (b"a"*(negotiation.MAX_REQUEST_BYTES+1), "control size"),
            (request(caps=(b"x"*negotiation.MAX_PACKET_BYTES,)), "packet too large"),
        ):
            with self.subTest(why=why), self.assertRaisesRegex(negotiation.ProtocolError, why):
                negotiation.parse(data,set())


@unittest.skipUnless(GIT, "stock Git needed for local protocol interoperability fixtures")
class StockNegotiationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-negotiation-"))).resolve()
        self.remote = self.root/"origin"
        self.remote.mkdir()
        self.git(self.remote, "init", "--object-format=sha1", "-b", "main", "-q")
        self.base = self.commit(self.remote, "base", 10)
        self.middle = self.commit(self.remote, "remote-middle", 11)
        self.latest = self.commit(self.remote, "remote-tip", 12)

    def git(self, cwd, *args, data=None, date=10):
        env = {k:v for k,v in os.environ.items()
               if not k.startswith(("GIT_", "CURL_")) and not k.upper().endswith("_PROXY")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
                   GIT_AUTHOR_DATE=f"{1704067200+date} +0000", GIT_COMMITTER_DATE=f"{1704067200+date} +0000")
        p = sp.run([GIT, *args], cwd=cwd, input=data, capture_output=True, timeout=30, env=env)
        self.assertEqual(p.returncode, 0, (args, p.stderr[-500:], p.stdout[-500:]))
        return p.stdout

    def commit(self, work, name, date):
        (work/"content").write_text(f"Normal local Git fixture {name}\n")
        self.git(work, "add", "content")
        self.git(work, "-c", "user.name=Negotiation fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", name, date=date)
        return self.git(work, "rev-parse", "HEAD").strip()

    def test_stock_upload_pack_ack_nak_oracle_including_no_done(self):
        unknown = b"a"*40 if b"a"*40 != self.base else b"b"*40
        cases = (([], True, ()), ([unknown],False,()), ([unknown],True,()),
                 ([unknown,self.base],False,(self.base.decode(),)),
                 ([self.base],True,(self.base.decode(),)),
                 ([self.middle],True,(self.middle.decode(),)))
        for haves, final, common in cases:
            with self.subTest(haves=len(haves), final=final, common=common):
                data = request((self.latest,), haves, final)
                self.assertEqual(negotiation.parse(data, set())[2], final)
                oracle = self.git(self.remote, "upload-pack", "--stateless-rpc",
                                  str(self.remote/".git"), data=data)
                status, pack_marker, contents = oracle.partition(b"PACK")
                self.assertEqual(status, negotiation.prefix(common))
                self.assertEqual(pack_marker, b"PACK" if final else b"")
                if final:
                    self.assertGreaterEqual(len(contents), 28)

    @contextmanager
    def _local_rpc(self, known, *, enable_detailed=False):
        fixtures = self

        class Advertisement(smart_http.Snapshot):
            def capabilities(self):
                added = (negotiation.MULTI_ACK_DETAILED,) if enable_detailed else ()
                return super().capabilities() + added

        limited_refs = Advertisement(((b"refs/heads/main", self.latest.decode()),),
                                     (b"refs/heads/main", self.latest.decode()))
        rounds, editions, failures = [], [], []

        class HTTP(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def _respond(self, content_type, payload):
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                assert self.path == "/repo.git/info/refs?service=git-upload-pack"
                one = self.headers.get("Git-Protocol") == "version=1"
                editions.append(one)
                adv = (pkt(b"# service=git-upload-pack\n")+FLUSH
                       + bytes(limited_refs.advertisement(one)))
                self._respond("application/x-git-upload-pack-advertisement",adv)

            def do_POST(self):
                assert self.path == "/repo.git/git-upload-pack"
                n = int(self.headers["Content-Length"])
                assert 0 < n <= negotiation.MAX_REQUEST_BYTES
                data = self.rfile.read(n)
                assert len(data) == n
                if self.headers.get("Content-Encoding","identity") == "gzip":
                    data = gzip.decompress(data)  # Only our local stock client generates this input.
                control = negotiation.parse_control(data, set(limited_refs.capabilities()))
                assert limited_refs.authorize(control.wants)
                selected = next((value for value in control.haves if value in known), None)
                common = (selected,) if selected is not None else ()
                response = negotiation.prefix(common, done=control.done, detailed=control.detailed)
                pack = b""
                if control.done:
                    revisions = list(control.wants) + (["^"+selected] if selected is not None else [])
                    pack = fixtures.git(fixtures.remote, "pack-objects", "--stdout", "--revs", "--window=0",
                                        data=("\n".join(revisions)+"\n").encode())
                    assert pack.startswith(b"PACK")
                rounds.append((control,common,response,len(pack)))
                self._respond("application/x-git-upload-pack-result", response+pack)

        class Service(ThreadingHTTPServer):
            def handle_error(self, *_):
                failures.append("local fixture request failed")

        server = Service(("127.0.0.1",0), HTTP)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval":0.1}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/repo.git", rounds, editions
        finally:
            server.shutdown()
            thread.join(10)
            server.server_close()
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, [])

    def test_real_stock_v0_v1_multiround_fetch_and_separate_clone(self):
        template = self.root/"client-template"
        self.git(self.root,"clone","--no-local","-q",str(self.remote),str(template))
        self.git(template,"reset","--hard",self.base.decode())
        # New local-only commits are prioritized before the shared base.
        # Neither the origin's newer tips nor their tracking refs survive.
        self.git(template,"update-ref","-d","refs/remotes/origin/main")
        self.git(template,"symbolic-ref","-d","refs/remotes/origin/HEAD")
        # A local clone receives complete origin objects, including now
        # unreachable objects. Trim these before derivation, or fetch
        # could incorrectly be a no-op on both clients.
        self.git(template,"reflog","expire","--expire=now","--all")
        self.git(template,"gc","--prune=now")
        for i in range(72):
            self.commit(template, f"diverged-local-{i:02}", 1000+i)
        known = set(self.git(self.remote,"rev-list",self.latest.decode()).decode().splitlines())
        full = self.git(self.remote,"pack-objects","--stdout","--revs","--window=0",data=self.latest+b"\n")
        with self._local_rpc(known, enable_detailed=True) as (origin, rounds, editions):
            for version in (0,1):
                client = self.root/f"client{version}"
                self.git(self.root,"clone","--no-local","-q",str(template),str(client))
                rounds.clear()
                editions.clear()
                self.git(client,"-c",f"protocol.version={version}","-c","fetch.negotiationAlgorithm=consecutive",
                         "fetch","--no-tags","-q",origin,"+refs/heads/main:refs/remotes/observed/main")
                self.assertEqual(editions,[bool(version)])
                self.assertGreaterEqual(len(rounds),2,rounds)
                self.assertTrue(rounds[0][0].detailed,rounds)
                self.assertFalse(rounds[0][0].done,rounds)
                self.assertEqual(rounds[0][1:],((),pkt(b"NAK\n"),0))
                self.assertTrue(rounds[-1][0].done,rounds)
                self.assertEqual(rounds[-1][1],(self.base.decode(),),rounds)
                self.assertLess(rounds[-1][3], len(full))
                self.assertEqual(self.git(client,"rev-parse","refs/remotes/observed/main").strip(),self.latest)
                self.git(client,"fsck","--strict")

            rounds.clear()
            editions.clear()
            fresh = self.root/"fresh"
            self.git(self.root,"-c","protocol.version=1","clone","-q",origin,str(fresh))
            self.assertEqual(editions,[True])
            self.assertTrue(rounds[-1][0].done)
            self.assertEqual(rounds[-1][1:],((),pkt(b"NAK\n"),len(full)))
            self.assertEqual((fresh/"content").read_text(),"Normal local Git fixture remote-tip\n")
            self.git(fresh,"fsck","--strict")

    def test_real_stock_early_common_is_replayed_with_detailed_and_safe_without(self):
        for i in range(45):
            common_tip = self.commit(self.remote, f"common-history-{i:02}", 100+i)
        clients = {}
        for enable in (False,True):
            for version in (0,1):
                dest = self.root / f"earlier-{int(enable)}-{version}"
                self.git(self.root,"clone","--no-local","-q",str(self.remote),str(dest))
                clients[enable,version] = dest
        self.latest = self.commit(self.remote,"remote-after-early-common",200)
        known = set(self.git(self.remote,"rev-list",self.latest.decode()).decode().splitlines())
        want_full = self.git(self.remote,"pack-objects","--stdout","--revs","--window=0",data=self.latest+b"\n")

        for enable in (False,True):
            with self._local_rpc(known, enable_detailed=enable) as (origin, rounds, editions):
                for version in (0,1):
                    client = clients[enable,version]
                    rounds.clear()
                    editions.clear()
                    self.git(client,"-c",f"protocol.version={version}","-c","fetch.negotiationAlgorithm=consecutive",
                             "fetch","--no-tags","-q",origin,"+refs/heads/main:refs/remotes/observed/main")
                    self.assertEqual(editions,[bool(version)])
                    self.assertGreaterEqual(len(rounds),2,rounds)
                    control, chosen, reply, packlen = rounds[0]
                    self.assertEqual(control.detailed,enable)
                    self.assertFalse(control.done)
                    self.assertIn(common_tip.decode(),control.haves)
                    self.assertEqual(chosen,(common_tip.decode(),))
                    expected = ((pkt(b"ACK "+common_tip+b" common\n") if enable else b"") + pkt(b"NAK\n"))
                    self.assertEqual((reply, packlen),(expected,0))
                    last, final_common, final_reply, final_size = rounds[-1]
                    self.assertTrue(last.done)
                    if enable:
                        self.assertIn(common_tip.decode(),last.haves,rounds)
                        self.assertEqual(final_common,(common_tip.decode(),))
                        self.assertEqual(final_reply,pkt(b"ACK "+common_tip+b"\n"))
                        self.assertLess(final_size,len(want_full))
                    self.assertEqual(self.git(client,"rev-parse","refs/remotes/observed/main").strip(),self.latest)
                    self.git(client,"fsck","--strict")


if __name__ == "__main__":
    unittest.main()
