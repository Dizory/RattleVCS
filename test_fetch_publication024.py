"""Final and intermediate responses must not disclose a certified OID after a ref/ACL change."""
from contextlib import contextmanager
from types import SimpleNamespace
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import forge_large_http as http, forge_large_multi as multi, forge_large_graph as graph, smart_http
from test_forge_large_http import Handler
from test_forge_large_multiref_http import A,B,C,PACK

class FetchResponses(TestCase):
    def run_case(self, done, change=None, offered=B, graph_common=B):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        refs={'main':A}
        allowed=[True]
        pkt=smart_http.pkt
        request=pkt(('want '+A+' multi_ack_detailed\n').encode())+smart_http.FLUSH+pkt(('have '+offered+'\n').encode())+(pkt(b'done\n') if done else smart_http.FLUSH)
        h=Handler(request,headers=[('Content-Type','application/x-git-upload-pack-request'),('Content-Length',str(len(request)))])
        h.server=SimpleNamespace(fetch_024_enabled=True,branch_enabled=True)
        output=[]
        @contextmanager
        def guard():
            self.assertFalse(h.guard_open); h.guard_open=True
            try:yield
            finally:h.guard_open=False
        def export(repo,heads,wants,haves,**kw):
            self.assertEqual((wants,haves),((A,),(offered,)));self.assertIs(kw['negotiation_only'],not done)
            f=None
            if done:
                f=tempfile.TemporaryFile(dir=root);f.write(PACK);f.flush();f.seek(0);output.append(f)
            if change=='ref':refs.update(main=C)
            if change=='acl':allowed[0]=False
            return f,len(PACK) if done else 0,(graph_common,) if graph_common else ()
        with patch.object(graph,'profile_limits',return_value=graph._classic_limits()),patch.object(multi,'heads',side_effect=lambda *a,**k:dict(refs)),patch.object(multi,'export_incremental_wants',side_effect=export):
            if change=='acl':
                with self.assertRaises(PermissionError):http._upload(h,root,guard,lambda: allowed[0],branches=True)
                self.assertEqual((h.status,h.wfile.getvalue()),([],b''))
            else:http._upload(h,root,guard,lambda: allowed[0],branches=True)
        self.assertTrue(all(f.closed for f in output));return h.wfile.getvalue()
    def test_ack_only_in_current_authorized_snapshot(self):
        for done in (False,True):
            self.assertEqual(self.run_case(done),(smart_http.pkt(('ACK '+B+'\n').encode())+PACK) if done else smart_http.pkt(('ACK '+B+' common\n').encode())+smart_http.pkt(b'NAK\n'))
            self.assertNotIn(B.encode(),self.run_case(done,change='ref'))
            self.run_case(done,change='acl')
            self.assertNotIn(C.encode(),self.run_case(done,graph_common=C))
    def test_no_trusted_common_falls_back(self):
        for done in (False,True):self.assertEqual(self.run_case(done,graph_common=None),smart_http.pkt(b'NAK\n')+(PACK if done else b''))
