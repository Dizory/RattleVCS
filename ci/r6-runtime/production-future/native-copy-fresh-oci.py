#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CI-only explicit fresh-copy gate, local scratch image, no network/registry/live state."""
import fcntl,hashlib,importlib.util,json,os,platform,re,secrets,sqlite3,stat,subprocess,sys,tempfile,time
from pathlib import Path
helper=Path(__file__).with_name("owner-oci-preflight-r1.py")
if hashlib.sha256(helper.read_bytes()).hexdigest()!="b17861acf99c7f25215f368f0bdbe164eff716b3efd0adc4198509c4fbe21666":
    raise SystemExit("helper pin refused")
spec=importlib.util.spec_from_file_location("preflight_fixture",helper)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
PHASE="initial"
def need(ok):
    if not ok:raise RuntimeError("fresh-copy gate refused")
def pin_image(image,expected,root):
    info=json.loads(m.docker("image","inspect",image))[0]
    arch={"aarch64":"arm64","x86_64":"amd64"}[platform.machine()]
    need(info["Id"]==image and info["Architecture"]==arch and info["Os"]=="linux" and info["Config"]["User"]=="65532:65532")
    need(not info["Config"].get("Volumes") and not info["Config"].get("ExposedPorts"))
    cid=m.docker("create","--pull","never","--network","none",image,"--help").decode().strip()
    try:
        mf=root/"runtime.sha256";m.docker("cp",cid+":/usr/share/doc/rattlevcs/NATIVE-RUNTIME-FILES.sha256",mf)
        need(m.sha(mf)==expected)
        pins={}
        for line in mf.read_text().splitlines():
            h,sep,path=line.partition("  ");need(sep and re.fullmatch("[a-f0-9]{64}",h) and path not in pins);pins[path]=h
        for name in ("rv-instance-init","rv-enroll"):
            f=root/name;m.docker("cp",cid+":"+m.BIN+name,f);need(m.sha(f)==pins["."+m.BIN+name])
    finally:m.docker("rm",cid)
def create_pair(root,image,*,seed_pat=False):
    for name in ("birth","active","journal","control"):
        p=root/name;p.mkdir(mode=0o700);os.chown(p,m.UID,m.UID)
    m.docker("run","--rm","-i",*m.flags(),*m.bind(root/"birth","/birth"),
             "--entrypoint",m.BIN+"rv-instance-init",image,"--with-readme",
             "/birth/instance","fresh-copy-fixture","fixtureowner",m.SLUG,
             data=(secrets.token_urlsafe(27)+"\n").encode())
    legacy=root/"legacy";os.rename(root/"birth/instance/forge",legacy)
    if seed_pat:
        now=int(time.time())
        db=legacy/"auth/auth.sqlite3"
        with sqlite3.connect(db) as c:
            c.execute("INSERT INTO personal_tokens VALUES(?,?,?,?,?,?,?,?)",
                      (secrets.token_urlsafe(16),"fixtureowner",m.SLUG,
                       hashlib.sha256(secrets.token_bytes(32)).digest(),"read","synthetic nonfresh",now,now+3600))
            c.commit()
    grant=root/"paired"
    grant.write_text("RATTLEVCS-RUST-PAIRED-VOLUMES-V1\nuid 65532\n"+
        "".join(f"{n} {(root/n).stat().st_dev} {(root/n).stat().st_ino}\n" for n in ("legacy","active","journal","control")))
    grant.chmod(0o444)
    return legacy
def invoke(root,image,op="copy-fresh",ro=True,expect=True):
    argv=["docker","--host",m.SOCKET,"run","--rm",*m.flags(),
         *m.bind(root/"legacy",m.BASE+"legacy",ro),*m.bind(root/"active",m.BASE+"active"),
         *m.bind(root/"journal",m.BASE+"journal"),*m.bind(root/"control",m.BASE+"control"),
         *m.bind(root/"paired","/etc/rattlevcs/paired-volumes.v1",True),
         "--entrypoint",m.BIN+"rv-enroll",image,op,
         m.BASE+"legacy",m.BASE+"active",m.BASE+"journal",m.BASE+"control",m.SLUG]
    result=subprocess.run(list(map(str,argv)),env=m.ENV,capture_output=True,timeout=50)
    need((result.returncode==0)==expect)
    return result.stdout
def empty(root):
    return all(not any((root/x).iterdir()) for x in ("journal","control"))
def main():
    global PHASE
    need(os.geteuid()==0 and len(sys.argv)==3)
    image,manifest=sys.argv[1:]
    need(re.fullmatch("sha256:[a-f0-9]{64}",image) and re.fullmatch("[a-f0-9]{64}",manifest))
    with tempfile.TemporaryDirectory(prefix="rv-copy-fresh-oci.",dir="/tmp") as t:
        root=Path(t);pin_image(image,manifest,root)
        lab=root/"positive";lab.mkdir(mode=0o700)
        legacy=create_pair(lab,image);before=m.tree(legacy)
        PHASE="nonempty_target"
        sentinel=lab/"active"/"existing";sentinel.write_text("test-only destination")
        os.chown(sentinel,m.UID,m.UID);sentinel.chmod(0o600);snapshot=m.tree(lab/"active")
        invoke(lab,image,expect=False)
        need(m.tree(legacy)==before and m.tree(lab/"active")==snapshot and empty(lab))
        sentinel.unlink()
        PHASE="writable_source_refusal"
        invoke(lab,image,ro=False,expect=False)
        need(m.tree(legacy)==before and not any((lab/"active").iterdir()) and empty(lab))
        PHASE="busy_source_refusal"
        with (legacy/".rv-forge.lock").open("rb") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            invoke(lab,image,expect=False)
        need(m.tree(legacy)==before and not any((lab/"active").iterdir()) and empty(lab))
        PHASE="fresh_copy"
        invoke(lab,image)
        copied=m.tree(lab/"active")
        need(copied==before and m.tree(legacy)==before and empty(lab))
        for rel in before:
            a=(legacy/rel).stat();b=(lab/"active"/rel).stat()
            need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino))
        PHASE="nonrepeatable_copy"
        invoke(lab,image,expect=False)
        need(m.tree(lab/"active")==copied and m.tree(legacy)==before and empty(lab))
        PHASE="cold_pair_preflight"
        need(invoke(lab,image,op="preflight-pair")==b"Cold pair preflight passed. No persistent records written; enrollment must independently repeat all checks.\n")
        need(m.tree(lab/"active")==copied and m.tree(legacy)==before and empty(lab))
        PHASE="used_auth_refusal"
        negative=root/"negative";negative.mkdir(mode=0o700)
        old=create_pair(negative,image,seed_pat=True);before_bad=m.tree(old)
        invoke(negative,image,expect=False)
        need(m.tree(old)==before_bad and not any((negative/"active").iterdir()) and empty(negative))
        print(json.dumps({"status":"PASS","fresh_copy_native":True,"nonempty_busy_rw_source_and_nonfresh_auth_refused":True,
                          "copy_independent_exact_mode_uid_gid_and_bytes":True,"pair_preflight_pass":True,
                          "no_automatic_pair":True,"network_none":True,"live":False,"physical":False},sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print(json.dumps({"status":"FAIL","phase":PHASE,"reason":type(e).__name__}));sys.exit(1)
