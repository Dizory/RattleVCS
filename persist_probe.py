"""Loopback-only RattleVCS v0.7 private persistence probe. No stock git or network DNS."""
import base64, hashlib, hmac, http.client, os, re, socket, ssl, stat, subprocess, sys, tempfile, zlib
from pathlib import Path
APP=Path('/opt/rv')
sys.path.insert(0,str(APP))
import pilot, private_boot

FILE='RV-PERSIST.txt'
PAYLOAD=b'RattleVCS private persistence check v1\n'
MSG='Private persistence fixture v1'
B='6dce86242d3b38c832479ef38600b9151607aa81'
T='d4368c618a2736d01e906b14296178e81ea75a40'
C='77216a14141accca826e200cf353c3e2ff3f84db'
BR=b'refs/heads/main'
Z=b'0'*40
def ok(x,m):
    if not x: raise ValueError(m)
def pkt(b):return ('%04x'%(len(b)+4)).encode()+b
def meta(repo):
    dirs={'objects','objects/pack','objects/info','refs','refs/heads','refs/tags'}
    files={'HEAD','config',pilot.MARKER}
    # Strictly bound even discovery of an unexpectedly large live store; do not read such objects.
    def scan(p, rel=''):
        for i,item in enumerate(os.scandir(p)):
            ok(i<16,'Unexpected repository entries; refused without a write')
            name=rel+item.name; s=item.stat(follow_symlinks=False)
            ok(s.st_uid==os.geteuid(),'Unexpected repository owner')
            if stat.S_ISDIR(s.st_mode):
                ok(name in dirs or name in {'objects/'+v[:2] for v in (C,T,B)},'Unexpected directory')
                yield name;yield from scan(item.path,name+'/')
            else:
                ok(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'Unexpected repository file')
                yield name
    ok(stat.S_ISDIR(repo.lstat().st_mode) and repo.lstat().st_uid==os.geteuid(),'Unexpected repository')
    found=set(scan(repo))
    small=dirs|files
    known=small|{'refs/heads/main'}|{'objects/'+v[:2] for v in (B,T,C)}|{'objects/'+v[:2]+'/'+v[2:] for v in (B,T,C)}
    ok(found==small or found==known,'Not an empty or exact known fixture repository; no changes')
    ok(pilot.privatefile(repo/pilot.MARKER,128)==pilot.MARK and (repo/'HEAD').stat().st_size==len(b'ref: refs/heads/main\n') and (repo/'HEAD').read_bytes()==b'ref: refs/heads/main\n','Wrong pilot or default branch')
    cfg=b'[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n\tlogallrefupdates = false\n'
    ok((repo/'config').stat().st_size==len(cfg) and (repo/'config').read_bytes()==cfg,'Unexpected repository configuration')
    if found==known:ok((repo/'refs/heads/main').stat().st_size==41 and (repo/'refs/heads/main').read_bytes()==C.encode()+b'\n','Other tip; refused')
    return found==known
def pack_fixture(app):
    # v0.7 CLI ignores GIT_AUTHOR_DATE; pin just the adapter clock in its disposable child process.
    driver="import sys,types; app=sys.argv.pop(1);sys.path.insert(0,app);import rv;rv.time=types.SimpleNamespace(time=lambda:1760000000);rv.main()"
    with tempfile.TemporaryDirectory() as d:
        env=dict(PATH='/nonexistent',HOME=d,GIT_AUTHOR_NAME='RattleVCS Pilot',GIT_AUTHOR_EMAIL='pilot@example.invalid')
        def cli(*a):
            r=subprocess.run([sys.executable,'-IB','-c',driver,str(app),*a],cwd=d,env=env,capture_output=True,timeout=60)
            ok(r.returncode==0,'Rattle CLI failed');return r.stdout
        cli('init');(Path(d)/FILE).write_bytes(PAYLOAD);cli('add',FILE)
        ok(cli('commit','-m',MSG).strip()==C.encode(),'Rattle fixture mismatch')
        return cli('pack-objects','main')
def decode(raw):
    # The fixture contains exactly 3 tiny full objects, exported by the pilot in stored zlib blocks.
    ok(len(raw)<16384 and raw[:12]==b'PACK\x00\x00\x00\x02\x00\x00\x00\x03' and hashlib.sha1(raw[:-20]).digest()==raw[-20:],'Invalid pack')
    a=b'RattleVCS Pilot <pilot@example.invalid> 1760000000 +0000'
    expected={1:(C,b'tree '+T.encode()+b'\nauthor '+a+b'\ncommitter '+a+b'\n\n'+MSG.encode()+b'\n'),2:(T,b'100644 '+FILE.encode()+b'\0'+bytes.fromhex(B)),3:(B,PAYLOAD)}
    at=12
    for _ in range(3):
        h=raw[at];at+=1; t=(h>>4)&7; n=h&15; shift=4
        while h&128:
            ok(shift<=18,'Oversize object header'); h=raw[at];at+=1;n|=(h&127)<<shift;shift+=7
        ok(t in expected and n<1024,'Unexpected object type or size')
        ident,want=expected.pop(t);dec=zlib.decompressobj();src=raw[at:-20];out=dec.decompress(src,1024)
        ok(dec.eof and len(out)==n and out==want,'Returned file, tree or commit differs')
        typ={1:b'commit',2:b'tree',3:b'blob'}[t]
        ok(hashlib.sha1(typ+b' '+str(n).encode()+b'\0'+out).hexdigest()==ident,'Wrong returned object id')
        at+=len(src)-len(dec.unused_data)
    ok(not expected and at==len(raw)-20,'Pack tail mismatch')

def probe(mode, expected_cert=None, *,data=Path('/data'),app=APP):
    ok(mode in ('seed','verify') and (mode=='seed' and expected_cert is None or mode=='verify' and isinstance(expected_cert,str) and re.fullmatch('[a-f0-9]{64}',expected_cert)),'Use seed, or verify plus the original public certificate fingerprint')
    ok(os.geteuid()!=0 and pilot.exact_mount(data),'Run as the non-root application inside the real volume mount')
    private_boot.check_dir(data);s=data/private_boot.DIR;private_boot.check_dir(s)
    names={p.name for p in data.iterdir()}; required={private_boot.DIR,pilot.LOCK,'repo.git'}
    ok(required<=names<=required|{'.rv-dokploy-domain-v1'} and {p.name for p in s.iterdir()}==private_boot.FILES,'Not the dedicated private pilot volume')
    if '.rv-dokploy-domain-v1' in names:private_boot.check_dir(data/'.rv-dokploy-domain-v1')
    ok(private_boot.read(s/'marker')==private_boot.MARK,'Invalid private pilot marker')
    rd,wr=[private_boot.read(s/(k+'.token'),64) for k in ('read','write')]
    ok(all(re.fullmatch(rb'[A-Za-z0-9_-]{48}\n',t) for t in (rd,wr)) and not hmac.compare_digest(rd,wr),'Invalid role state')
    rd,wr=rd[:-1],wr[:-1]
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.hostname_checks_common_name=False
    pem=private_boot.read(s/'pilot-ca.pem').decode('ascii');ctx.load_verify_locations(cadata=pem)
    fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    if expected_cert:ok(hmac.compare_digest(fp,expected_cert),'Certificate changed since seed')
    U='git-upload-pack'; W='git-receive-pack'
    def request(service,token,body=None,status=200):
        path='/repo.git/'+('info/refs?service='+service if body is None else service)
        with socket.create_connection(('127.0.0.1',8443),timeout=20) as raw:
            with ctx.wrap_socket(raw,server_hostname=private_boot.HOST) as sock:
                ok(hmac.compare_digest(hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest(),fp),'Peer certificate differs from pin')
                c=http.client.HTTPConnection(private_boot.HOST);c.sock=sock
                head={'Host':private_boot.HOST,'Connection':'close'}
                if token:head['Authorization']='Basic '+base64.b64encode(b'rattle:'+token).decode('ascii')
                if body is not None:head['Content-Type']='application/x-'+service+'-request'
                c.request('GET' if body is None else 'POST',path,body=body,headers=head)
                with c.getresponse() as r:
                    ok(r.status==status,'Private TLS role/status mismatch')
                    if status==200:ok(r.getheader('Content-Type')=='application/x-'+service+('-advertisement' if body is None else '-result'),'Wrong response type')
                    value=r.read(16385);ok(len(value)<=16384,'Oversize response');return value
    def ad(service,exists):
        header=pkt(b'# service='+service.encode()+b'\n')+b'0000'
        hit=C.encode() if exists else Z; n=BR if exists else b'capabilities^{}'
        if service==W:
            rows=pkt(hit+b' '+n+b'\0report-status no-thin ofs-delta object-format=sha1\n')
        elif exists:
            rows=pkt(hit+b' HEAD\0symref=HEAD:'+BR+b'\n')+pkt(hit+b' '+BR+b'\n')
        else: rows=pkt(Z+b' capabilities^{}\0\n')
        return header+rows+b'0000'
    known=meta(data/'repo.git')
    if mode=='verify':ok(known,'Fixture absent after restart')
    for svc,token,wrong in ((U,rd,wr),(W,wr,rd)):
        request(svc,None,status=401);request(svc,wrong,status=401)
        ok(request(svc,token)==ad(svc,known),'Advertisement mismatch')
    if not known:
        pack=pack_fixture(app);decode(pack)
        ok(not meta(data/'repo.git'),'Repository changed before push')
        body=pkt(Z+b' '+C.encode()+b' '+BR+b'\0report-status\n')+b'0000'+pack
        ok(request(W,wr,body)==pkt(b'unpack ok\n')+pkt(b'ok refs/heads/main\n')+b'0000','First-create push not confirmed')
    ok(meta(data/'repo.git') and request(U,rd)==ad(U,True),'Fixture tip not confirmed')
    blob=request(U,rd,pkt(b'want '+C.encode()+b'\n')+b'0000'+pkt(b'done\n'));prefix=pkt(b'NAK\n')
    ok(blob.startswith(prefix),'Unexpected fetch response');decode(blob[len(prefix):])
    print('RATTLE_PERSIST_PASS',mode,'created='+('no' if known else 'yes'),'commit='+C,'tls_cert_sha256='+fp,'roles=ok contents=ok')
    return fp
if __name__=='__main__':
    try:probe(*sys.argv[1:])
    except Exception as e:
        print('RATTLE_PERSIST_REFUSED:',str(e) if isinstance(e,ValueError) else type(e).__name__,file=sys.stderr)
        sys.exit(1)
