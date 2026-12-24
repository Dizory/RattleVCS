#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthetic stock Git -> exact native Large core -> stock Git. No live owner/ACL/ref CAS claim."""
import hashlib
import json
import os
import random
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

FIXTURE=Path(sys.argv[1]).resolve(strict=True)
assert len(sys.argv)==2 and os.geteuid()!=0
assert int(next(row.split()[1] for row in Path('/proc/meminfo').read_text().splitlines() if row.startswith('MemAvailable:'))) >= 2097152
GIT=shutil.which("git")
assert GIT
env={'PATH':'/usr/bin:/bin:/usr/local/bin','LC_ALL':'C.UTF-8','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
     'GIT_TERMINAL_PROMPT':'0','GIT_AUTHOR_NAME':'Large Rust QA','GIT_AUTHOR_EMAIL':'fixture@example.invalid',
     'GIT_COMMITTER_NAME':'Large Rust QA','GIT_COMMITTER_EMAIL':'fixture@example.invalid'}
def run(cmd,cwd,**kw):
    p=subprocess.run(cmd,cwd=cwd,env=env,stderr=subprocess.PIPE,timeout=140,check=True,**kw)
    return p.stdout
def g(cwd,*args,**kw): return run([GIT,*args],cwd,stdout=subprocess.PIPE,**kw).strip()
def native(root,*args): return run([FIXTURE,*args],root,stdout=subprocess.PIPE)
def sha(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def validate(root,repo,tip,size,expected):
    g(repo,'fsck','--strict','--full','--no-dangling')
    assert native(root,'view',repo,tip,'cad.bin').strip()==('VIEW_BYTES '+str(size)).encode()
    raw=root/'native.raw'; archive=root/'native.zip'
    native(root,'download',repo,tip,'cad.bin',raw)
    assert raw.stat().st_size==size and sha(raw)==expected
    native(root,'download',repo,tip,'ZIP',archive)
    with zipfile.ZipFile(archive) as z:
        assert z.namelist()==['cad.bin'] and z.getinfo('cad.bin').file_size==size
        with z.open('cad.bin') as inp: assert hashlib.file_digest(inp,'sha256').hexdigest()==expected
    exported=root/'native.pack'
    native(root,'export',repo,exported)
    oracle=root/'native-oracle.git'
    g(root,'init','--bare','--object-format=sha1','-q',str(oracle))
    with exported.open('rb') as p:run([GIT,'index-pack','--stdin'],oracle,stdin=p,stdout=subprocess.PIPE)
    g(oracle,'update-ref','refs/heads/main',tip)
    g(oracle,'fsck','--strict','--full','--no-dangling')
    digest=root/'native.blob'
    with digest.open('wb') as f:run([GIT,'cat-file','blob',tip+':cad.bin'],oracle,stdout=f)
    assert digest.stat().st_size==size and sha(digest)==expected
    return exported.stat().st_size

def scenario(mib):
    size=mib*1024*1024
    rng=random.Random(0x52564c47+mib)
    with tempfile.TemporaryDirectory(prefix='rv-large-native-qa.') as d:
        root=Path(d); work=root/'work'; work.mkdir()
        repo=root/'sample.git'; repo.mkdir(mode=0o700)
        for n in ('objects','objects/info','objects/pack','refs','refs/heads','refs/tags'):(repo/n).mkdir(mode=0o700)
        (repo/'HEAD').write_bytes(b'ref: refs/heads/main\n')
        (repo/'config').write_bytes(b'[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha1\n')
        (repo/'.rv-forge-registration').write_bytes(b'sample:'+b'a'*64)
        g(work,'init','--object-format=sha1','-b','main','-q')
        blob=work/'cad.bin'
        with blob.open('wb') as out:
            for _ in range(size//65536):out.write(rng.randbytes(65536))
        g(work,'add','cad.bin');g(work,'commit','-qm','Large ordinary object')
        tip=g(work,'rev-parse','HEAD').decode()
        pack=root/'stock.pack'
        with pack.open('wb') as f:run([GIT,'pack-objects','--stdout','--revs','--window=0'],work,input=(tip+'\n').encode(),stdout=f)
        full=pack.stat().st_size
        assert size<full<40*1024*1024
        native(root,'push',repo,'0',tip,pack)
        assert not (repo/'refs/heads/main').exists()
        # Explicit independent QA oracle updates refs; not production CAS.
        g(repo,'update-ref','refs/heads/main',tip)
        pack.unlink()
        thin_size=None
        if mib==24:
            external_oid=g(work,'rev-parse',tip+':cad.bin').decode()
            original=sha(blob)
            with blob.open('r+b') as f:f.seek(65536);f.write(rng.randbytes(48))
            assert sha(blob)!=original
            g(work,'add','cad.bin');g(work,'commit','-qm','Thin delta update')
            new=g(work,'rev-parse','HEAD').decode()
            thin=root/'thin.pack'
            with thin.open('wb') as f:
                run([GIT,'pack-objects','--stdout','--revs','--thin','--window=10','--depth=8'],work,input=(new+'\n^'+tip+'\n').encode(),stdout=f)
            thin_size=thin.stat().st_size
            assert 32<thin_size<size//8 and bytes.fromhex(external_oid) in thin.read_bytes()
            native(root,'push',repo,tip,new,thin)
            assert g(repo,'rev-parse','main').decode()==tip
            g(repo,'update-ref','refs/heads/main',new,tip)
            tip=new
        expected=sha(blob)
        outbound=validate(root,repo,tip,size,expected)
        return {'raw_blob_bytes':size,'stock_full_pack_bytes':full,'stock_external_thin_pack_bytes':thin_size,
                'native_export_pack_bytes':outbound,'stock_fsck':True,'raw_zip_exact':True,'native_core_install':True,
                'production_publication':False,'http':False,'owner_acl_journal':False}
os.umask(0o077)
print(json.dumps({'scope':'Large core only; explicit independent stock ref update','scenarios':[scenario(24),scenario(32)]},sort_keys=True))
