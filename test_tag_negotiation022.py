"""Bounded HTTP control-body interoperability; PACK transport is unchanged."""
import gzip
from unittest import TestCase
from unittest.mock import patch
import forge_large_http as http
from test_forge_large_http import Handler


class StockNegotiation(TestCase):
    def message(self,body,encoding='gzip',extra=()):
        rows=[('Content-Length',str(len(body)))];rows+=[] if encoding is None else [('Content-Encoding',encoding)]
        return Handler(body,headers=rows+list(extra))
    def test_roundtrip_fixed_or_chunked_with_exact_expanded_limit(self):
        from test_forge_large_http import chunk
        src=b'0123456789ABCDEF'*8; wire=gzip.compress(src)
        with patch.object(http.smart_http,'MAX_UPLOAD_REQUEST',len(src)):
            self.assertEqual(http._upload_control(self.message(wire)),src)
            pkt=Handler(chunk(wire[:12])+chunk(wire[12:])+b'0\r\n\r\n',headers=(('Transfer-Encoding','chunked'),('Content-Encoding','gzip')))
            self.assertEqual(http._upload_control(pkt),src)
            self.assertEqual(http._upload_control(self.message(src,encoding=None)),src)
            self.assertEqual(http._upload_control(self.message(src,encoding='identity')),src)
    def test_single_complete_member_and_both_limits(self):
        with patch.object(http.smart_http,'MAX_UPLOAD_REQUEST',128):
            good=gzip.compress(b'negotiation')
            for body,code in [(good[:-1],400),(good+b'x',400),(good+good,400),(gzip.compress(b''),400),(gzip.compress(b'x'*129),413),(b'x'*129,413)]:
                with self.subTest(len=len(body),code=code), self.assertRaises(http.RequestError) as err:http._upload_control(self.message(body))
                self.assertEqual(err.exception.status,code)
            with self.assertRaises(http.RequestError) as err:http._upload_control(self.message(good,extra=(('Content-Encoding','gzip'),)))
            self.assertEqual(err.exception.status,415)
            with self.assertRaises(http.RequestError) as err:http._framing(self.message(good),128)
            self.assertEqual(err.exception.status,415)
