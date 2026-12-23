"""Rehearse the same three persistent directories on 0.12, 0.13, then 0.12."""
import hashlib,io,json,os,secrets,subprocess as sp,sys,tempfile,zipfile
from pathlib import Path
from unittest.mock import patch
from test_v09_upgrade import Harness,require,_check_ports,_http,_git,_commit,_clone_and_check,FORGE_URL,PROJECT,_snapshot,_db_version
from test_v011_upgrade import _auth_demo,_verify_inherited,PAT,ADVERT,HIDDEN
import forge_auth
from test_v012_upgrade import request
import persist_probe
HERE=Path(__file__).resolve().parent
def exercise(old,new,nginx):
    _check_ports();owner=('owner',secrets.token_urlsafe(27));viewer=('reader',secrets.token_urlsafe(27))
    prefix='/git/'+PROJECT+'.git/info/lfs/objects/'
    data=b'Synthetic STEP.\n'*128;key=hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory(prefix='rv-v013-lifecycle-') as name:
        work=Path(name);h=Harness(work,nginx);lfs=work/'lfs';lfs.mkdir(mode=0o700);client=work/'client';client.mkdir()
        _git(client,'init','--object-format=sha1','-b','main','-q')
        tip=_commit(client,'existing.txt',b'Original project\n');path=f'/r/{PROJECT}/archive.zip?branch=main&oid={tip.decode("ascii")}'
        opts=dict(domain=True,enabled=True,ro=False,lfs=lfs)
        with patch.object(persist_probe.pilot,'exact_mount',side_effect=lambda path,**_:Path(path)==h.data):
            with h.ready('seed',old,h.old,domain=False,enabled=False):persist_probe.probe('seed',data=h.data,app=old)
            with h.ready('domain',old,h.old,domain=True,enabled=False):require(_http('/').status==200,'edge')
            with h.ready('active-old',old,h.old,policy='fresh',lfs_policy='fresh',**opts):
                result=sp.run([sys.executable,'-B','-c',"import json,sys; from pathlib import Path; import forge_auth; forge_auth.Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",str(h.old)],cwd=old,input=json.dumps(owner).encode(),capture_output=True,timeout=20)
                require(not result.returncode,'old owner bootstrap')
                auth=_auth_demo(owner,viewer);pat=auth[-1];_git(client,'push',FORGE_URL,'main',account=owner)
                require(request(prefix+key,owner,'PUT',data,'application/octet-stream')[0] in(200,201,204),'put old')
                require(request(prefix+key,pat)==(200,data),'old LFS')
                rv=_http('/tokens/issue',cookie=auth[2],form=dict(csrf=auth[3],slug=PROJECT,scope='read',days='2',label='Revocation fixture'))
                raws=PAT.findall(rv.body);require(rv.status==200 and len(raws)==1,'fixture token')
                dead=(viewer[0],raws[0].decode('ascii'))
                tokenid=next(row['id'] for row in forge_auth.Store(h.old/'auth').list_pats(viewer[0]) if row['label']=='Revocation fixture')
                require(_http(ADVERT,account=dead).status==200,'second token starts valid')
                require(_http(path,cookie=auth[2]).status!=200,'ZIP previously not enabled')
            capture=_snapshot(lfs)
            for label,app,zip_enabled in [('upgrade',new,True),('rollback',old,False),('return',new,True)]:
                with h.ready(label,app,h.old,**opts):
                    if label=='upgrade':
                        for level,expected in [('viewer',200),('none',404)]:
                            require(_http('/access',cookie=auth[0],form=dict(csrf=auth[1],slug=HIDDEN,username=viewer[0],level=level)).status==303,'fixture ACL write')
                            require(_http('/r/'+HIDDEN,cookie=auth[2]).status==expected,'grant and revoke observed')
                        require(_http('/tokens/revoke',cookie=auth[2],form=dict(csrf=auth[3],id=tokenid)).status==303,'revoke during upgrade')
                    require(_http(ADVERT,account=dead).status==401 and request(prefix+key,dead)[0]==401,'revoked token resurrected')
                    _verify_inherited(*auth);require(_db_version(h.old)==4,'schema')
                    require(request(prefix+key,pat)==(200,data),'LFS continuity')
                    response=_http(path,cookie=auth[2]);require((response.status==200)==zip_enabled,'ZIP feature delivery')
                    if zip_enabled:
                        with zipfile.ZipFile(io.BytesIO(response.body)) as z:
                            require(z.testzip() is None and z.read('existing.txt')==b'Original project\n','ZIP committed bytes')
                    _clone_and_check(work,label+'-git-fetch',pat,tip,filename='existing.txt',content=b'Original project\n')
                require(_snapshot(lfs)==capture,'LFS modified by archive/version switching')
    print('PASS: v0.12 active triple -> v0.13 -> rollback -> return; session, ACL, scoped PAT, Git ref/content, LFS bytes/metadata and ZIP')
if __name__=='__main__':exercise(Path(os.environ.get('RV_TEST_V012_APP',HERE / "fixtures" / "releases" / "0.12")).resolve(),Path(os.environ.get('RV_TEST_NEW_APP',HERE)).resolve(),Path(os.environ.get('RV_TEST_NGINX',"/usr/sbin/nginx")).resolve())
