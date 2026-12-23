# SPDX-License-Identifier: MIT
"""Test fixture only: disposable credentials, ephemeral IPv4 loopback, no LAN."""
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
def main():
    binary=pathlib.Path(sys.argv[1]).resolve(strict=True)
    query=[str(binary)] if len(sys.argv)==2 else [str(pathlib.Path(sys.argv[2]).resolve(strict=True)),str(binary)]
    old=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='rv-rattle-tls-') as tmp:
            d=pathlib.Path(tmp)
            def ossl(*args):
                subprocess.run(['openssl',*args],cwd=d,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            for x in ('issuer','other'):
                ossl('req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN='+x,'-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',x+'.key','-out',x+'.crt')
            ossl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=fixture.test','-keyout','leaf.key','-out','leaf.csr')
            (d/'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:fixture.test\n')
            ossl('x509','-req','-in','leaf.csr','-CA','issuer.crt','-CAkey','issuer.key','-set_serial','2','-days','1','-sha256','-extfile','leaf.ext','-out','leaf.crt')
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(d/'leaf.crt',d/'leaf.key')
            for name,ca,peer,allow in [('trusted','issuer','expected',True),('name mismatch','issuer','other',False),('untrusted signer','other','expected',False),('missing CA',None,'expected',False)]:
                (d/'ca.pem').unlink(missing_ok=True)
                if ca:(d/'ca.pem').write_bytes((d/(ca+'.crt')).read_bytes())
                receipts=[]
                unexpected=[]
                with socket.socket() as listener:
                    listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(6)
                    def serve():
                        try:
                            with listener.accept()[0] as con:
                                con.settimeout(4)
                                with ctx.wrap_socket(con,server_side=True) as chan:
                                    if chan.recv(1)==b'Q':
                                        receipts.append(True)
                                        chan.sendall(b'A')
                        except (ssl.SSLError,ConnectionResetError):pass
                        except Exception as exc:unexpected.append(type(exc).__name__)
                    t=threading.Thread(target=serve);t.start()
                    p=subprocess.run(query+[str(listener.getsockname()[1]),peer],cwd=d,capture_output=True,timeout=8);t.join(7)
                assert not t.is_alive() and not unexpected,(name,unexpected)
                assert p.returncode==(0 if allow else 1) and bool(receipts)==allow,(name,p.returncode,p.stderr)
                assert p.stdout==(b'RATTLE_TLS_VERIFIED_ECHO_PASS\n' if allow else b''),name
                print(name+': PASS')
    finally:os.umask(old)
if __name__=='__main__':main()
