from email.message import Message
from types import SimpleNamespace
import unittest
from forge_server import Handler
class SessionCookie(unittest.TestCase):
 def parse(self,*rows):
  h=Message()
  for row in rows:h['Cookie']=row
  return Handler.cookie(SimpleNamespace(headers=h))
 def test_scope_and_caps(self):
  token='a'*43; auth='__Host-rvsession='+token
  self.assertEqual(self.parse('ambient='+'b'*2500+'; '+auth),token)
  self.assertEqual(self.parse('ambient=z',auth),token)
  for rows in [(auth,auth),(auth+'; '+auth,),('__Host-rvsession=?; '+auth,),
               ('rvsession='+token,),('__Host-rvsession='+token+'?',),
               ('b'*32769+'; '+auth,),tuple('other=v' for _ in range(8))+(auth,)]:
   with self.subTest(case=len(rows)):self.assertEqual(self.parse(*rows),'')
if __name__=='__main__':unittest.main()
