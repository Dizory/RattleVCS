"""Credential-free helpers for the disposable fixture only."""
import http.client
import shutil

PASSWORD_HASH="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"

def bin_install(path,directory,name):
    result=directory/name
    shutil.copyfile(path,result)
    result.chmod(0o500)
    return result

def pkt(body):
    return f"{len(body)+4:04x}".encode()+body

def fetch(port,*,credentials=None,method="GET",route="/",body=None,ctype=None):
    connection=http.client.HTTPConnection("127.0.0.1",port,timeout=40)
    hdr={} if credentials is None else {"Authorization":credentials}
    if ctype:hdr["Content-Type"]=ctype
    try:
        connection.request(method,route,body=body,headers=hdr)
        res=connection.getresponse()
        return res.status,dict(res.getheaders()),res.read()
    finally:
        connection.close()
