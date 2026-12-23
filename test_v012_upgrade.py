"""Rehearse same-schema Forge v0.11→v0.12 optional LFS volume and rollback."""
from pathlib import Path
import hashlib, http.client, json, os, secrets, sqlite3, ssl, subprocess as sp, sys, tempfile
from unittest.mock import patch
from test_v09_upgrade import Harness,require,_check_ports,_http,_headers,_git,_commit,_clone_and_check,FORGE_URL,PROJECT,LEGACY_URL,ORIGIN_PORT,_snapshot,_db_version
from test_v011_upgrade import _auth_demo,_verify_inherited
import persist_probe
HERE=Path(__file__).resolve().parent
def request(path,account,method='GET',body=None,content_type='application/vnd.git-lfs+json'):
    headers=_headers(account);headers['Content-Type']=content_type;headers['Accept']='application/vnd.git-lfs+json'
    conn=http.client.HTTPConnection('127.0.0.1',ORIGIN_PORT,timeout=30)
    try:
        conn.request(method,path,body=body,headers=headers)
        with conn.getresponse() as r:return r.status,r.read()
    finally:conn.close()
def exercise(old,new,nginx):
    _check_ports();owner=('owner',secrets.token_urlsafe(27));viewer=('reader',secrets.token_urlsafe(27))
    prefix='/git/'+PROJECT+'.git/info/lfs/objects/'
    payload=b'Fixture-only STEP preview.\n'*128;oid=hashlib.sha256(payload).hexdigest()
    batch=lambda operation:json.dumps({'operation':operation,'transfers':['basic'],'objects':[{'oid':oid,'size':len(payload)}]}).encode()
    with tempfile.TemporaryDirectory(prefix='rv-lfs-lifecycle-') as name:
        work=Path(name);h=Harness(work,nginx);lfs=work/'lfs';lfs.mkdir(mode=0o700);client=work/'client';client.mkdir()
        _git(client,'init','--object-format=sha1','-b','main','-q');tip=_commit(client,'existing.txt',b'Original project\n')
        with patch.object(persist_probe.pilot,'exact_mount',side_effect=lambda path,**_:Path(path)==h.data):
            with h.ready('seed',old,h.old,domain=False,enabled=False):persist_probe.probe('seed',data=h.data,app=old)
            with h.ready('domain',old,h.old,domain=True,enabled=False):require(_http('/').status==200,'edge')
            with h.ready('schema4-old',old,h.old,domain=True,enabled=True,policy='fresh',ro=False):
                proc=sp.run([sys.executable,'-B','-c',"import json,sys; from pathlib import Path; import forge_auth; forge_auth.Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",str(h.old)],cwd=old,input=json.dumps(owner).encode(),capture_output=True,timeout=15)
                require(not proc.returncode,'old bootstrap')
                auth=_auth_demo(owner,viewer);pat=auth[-1];_git(client,'push',FORGE_URL,'main',account=owner)
            require(_db_version(h.old)==4,'old schema')
            with h.ready('off',new,h.old,domain=True,enabled=True,ro=False):
                _verify_inherited(*auth)
                require(request(prefix+'batch',owner,'POST',batch('upload'))[0] not in(200,201),'unexpected LFS access while off')
            require(not any(lfs.iterdir()),'disabled mode changed future LFS volume')
            h.refuses('existing-empty',new,h.old,b'Existing LFS volume missing',domain=True,enabled=True,ro=False,lfs=lfs)
            with h.ready('enabled',new,h.old,domain=True,enabled=True,ro=False,lfs=lfs,lfs_policy='fresh'):
                code,obj=request(prefix+'batch',owner,'POST',batch('upload'));require(code==200 and 'upload' in json.loads(obj)['objects'][0]['actions'],'upload batch')
                require(request(prefix+oid,owner,'PUT',payload,'application/octet-stream')[0] in(200,201,204),'put')
                require(request(prefix+oid,pat)==(200,payload),'get through restricted inherited PAT')
            listed={p.name for p in lfs.iterdir()};require(listed=={'.rv-lfs-binding-v1','store'},'independent store expected')
            with h.ready('restart',new,h.old,domain=True,enabled=True,ro=False,lfs=lfs):
                require(request(prefix+oid,pat)==(200,payload),'object after restart')
            capture=_snapshot(lfs)
            with h.ready('rollback',old,h.old,domain=True,enabled=True,ro=False):
                _verify_inherited(*auth)
                _clone_and_check(work,'rollback-existing',pat,tip,filename='existing.txt',content=b'Original project\n')
                require(_db_version(h.old)==4,'unchanged schema')
                cert=h.data/persist_probe.private_boot.DIR/'pilot-ca.pem';fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest();persist_probe.probe('verify',fp,data=h.data,app=old)
            require(_snapshot(lfs)==capture,'rollback touched LFS')
            with h.ready('re-enable',new,h.old,domain=True,enabled=True,ro=False,lfs=lfs):require(request(prefix+oid,pat)==(200,payload),'restore LFS')
    print('PASS: unchanged schema4 and legacy; opt-in independent LFS; authorized transfer, restart, 0.11 rollback, 0.12 re-enable')
if __name__=='__main__':exercise(Path(os.environ.get('RV_TEST_V011_APP',HERE / "fixtures" / "releases" / "0.11")).resolve(),Path(os.environ.get('RV_TEST_NEW_APP',HERE)).resolve(),Path(os.environ.get('RV_TEST_NGINX',"/usr/sbin/nginx")).resolve())
