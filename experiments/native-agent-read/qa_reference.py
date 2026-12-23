# SPDX-License-Identifier: MIT
# Test-only adapter for a sealed reference release. It creates a fresh synthetic store.
import json,ssl,contextlib,threading,http.client
from pathlib import Path
from public_oracle import copy_baseline

ROWS_CAP=1000000
def need(ok,message):
 if not ok:raise ValueError(message)

def exchange(port,path,*,method="GET",body=None,headers=None,tls=None):
    need(path.startswith("/") and not path.startswith("//"),"only local HTTP paths")
    cls=http.client.HTTPSConnection if tls else http.client.HTTPConnection
    kw={"context":tls} if tls else {}
    args=dict(headers or {})
    if body is not None:
        method="POST" if method=="GET" else method
        body=json.dumps(body,separators=(",",":")).encode("ascii")
        args["Content-Type"]="application/json"
    with contextlib.closing(cls("127.0.0.1",port,timeout=12,**kw)) as c:
        c.request(method,path,body=body,headers=args)
        with c.getresponse() as r:
            data=r.read(ROWS_CAP+1)
            need(len(data)<=ROWS_CAP,"fixture HTTP response bound")
            return r.status,dict(r.getheaders()),data


@contextlib.contextmanager
def current_server(app):
    from forge_server import make_server
    from test_large_git014 import certpair
    cert,key=certpair(app.parent)
    root=app.parent/"schema6-fixture"
    root.mkdir(mode=0o700)
    with make_server(root,("127.0.0.1",0),"https://127.0.0.1",discussions_enabled=True) as server:
        server.origin=f"https://127.0.0.1:{server.server_port}"
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.03},daemon=True)
        t.start()
        git=None
        try:yield server,root,git,ssl.create_default_context(cafile=str(cert))
        finally:server.shutdown();t.join(3)
