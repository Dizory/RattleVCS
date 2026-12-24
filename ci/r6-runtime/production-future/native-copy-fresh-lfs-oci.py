#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native pristine LFS setup in a local scratch OCI, no existing data/ports/provider."""
import fcntl,hashlib,importlib.util,json,os,re,stat,subprocess,sys,tempfile
from pathlib import Path
helper=Path(__file__).with_name("native-copy-fresh-oci.py")
if hashlib.sha256(helper.read_bytes()).hexdigest()!="c458af47e258e581b41d7116cbfca6e8fce9464718d6f68b37a80ba8c29a4c95":
    raise SystemExit("helper pin refused")
spec=importlib.util.spec_from_file_location("fresh_forge",helper)
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
m=f.m
PHASE="initial"
def need(ok):
    if not ok:raise RuntimeError("fresh LFS gate refused")
def invoke(root,image,op="copy-fresh-lfs",ro=True,expect=True):
    argv=["docker","--host",m.SOCKET,"run","--rm",*m.flags(),
         *m.bind(root/"legacy",m.BASE+"legacy",True),*m.bind(root/"active",m.BASE+"active"),
         *m.bind(root/"journal",m.BASE+"journal"),*m.bind(root/"control",m.BASE+"control"),
         *m.bind(root/"lfs-original",m.BASE+"lfs-original",ro),
         *m.bind(root/"lfs-copy",m.BASE+"lfs-copy"),
         *m.bind(root/"lfs-trust",m.BASE+"lfs-trust"),
         *m.bind(root/"paired","/etc/rattlevcs/paired-volumes.v1",True),
         "--entrypoint",m.BIN+"rv-enroll",image,op,
         m.BASE+"legacy",m.BASE+"active",m.BASE+"journal",m.BASE+"control",m.BASE+"lfs-original",m.BASE+"lfs-copy"]
    if op=="lfs":argv.append(m.BASE+"lfs-trust")
    argv.append(m.SLUG)
    r=subprocess.run(list(map(str,argv)),env=m.ENV,capture_output=True,timeout=60)
    need((r.returncode==0)==expect)
    return r.stdout
def owned_dir(p):
    p.mkdir(mode=0o700);os.chown(p,m.UID,m.UID)
def owned_file(p,data,mode):
    p.write_bytes(data);os.chown(p,m.UID,m.UID);p.chmod(mode)
def main():
    global PHASE
    need(os.geteuid()==0 and len(sys.argv)==3)
    image,manifest=sys.argv[1:]
    need(re.fullmatch("sha256:[a-f0-9]{64}",image) and re.fullmatch("[a-f0-9]{64}",manifest))
    with tempfile.TemporaryDirectory(prefix="rv-copy-fresh-lfs-oci.",dir="/tmp") as t:
        root=Path(t);f.pin_image(image,manifest,root)
        lab=root/"fixture";lab.mkdir(mode=0o700)
        PHASE="native_forge_pair"
        legacy=f.create_pair(lab,image)
        f.invoke(lab,image)
        f.invoke(lab,image,op="pair")
        origin=lab/"lfs-original";os.rename(lab/"birth/instance/lfs",origin)
        target=lab/"lfs-copy"
        for p in (target,lab/"lfs-trust"):owned_dir(p)
        before=m.tree(origin);forge_before={n:m.tree(lab/n) for n in ("legacy","active","journal","control")}
        def unchanged(source=before,empty=True):
            need(m.tree(origin)==source and not any((lab/"lfs-trust").iterdir()))
            need({n:m.tree(lab/n) for n in forge_before}==forge_before)
            if empty:need(not any(target.iterdir()))
        PHASE="writable_origin_refusal"
        invoke(lab,image,ro=False,expect=False);unchanged()
        PHASE="nonempty_target_refusal"
        sentinel=target/"occupied";owned_file(sentinel,b"test-only target data",0o600)
        snap=m.tree(target);invoke(lab,image,expect=False);unchanged(empty=False);need(m.tree(target)==snap);sentinel.unlink()
        PHASE="bad_binding_refusal"
        marker=origin/".rv-lfs-binding-v1";original=marker.read_bytes()
        marker.write_bytes(b"RattleVCS Forge LFS binding v1\n"+b"0"*64+b"\n")
        altered=m.tree(origin);invoke(lab,image,expect=False);unchanged(altered)
        marker.write_bytes(original);unchanged()
        PHASE="existing_object_refusal"
        repo=origin/"store/repos"/m.SLUG;owned_dir(repo)
        data=b"synthetic object must not be copied";obj=repo/hashlib.sha256(data).hexdigest();owned_file(obj,data,0o400)
        nonfresh=m.tree(origin);invoke(lab,image,expect=False);unchanged(nonfresh)
        obj.unlink();repo.rmdir();unchanged()
        PHASE="busy_origin_refusal"
        with (origin/"store/.rv-lfs-writer.lock").open("rb") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            invoke(lab,image,expect=False)
        unchanged()
        PHASE="fresh_copy"
        invoke(lab,image);unchanged(empty=False)
        copied=m.tree(target);need(copied==before)
        for rel in before:
            a=(origin/rel).stat();b=(target/rel).stat()
            need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino))
        PHASE="repeat_copy_refusal"
        invoke(lab,image,expect=False);unchanged(empty=False);need(m.tree(target)==copied)
        PHASE="separate_native_lfs_binding"
        invoke(lab,image,op="lfs")
        need({p.name for p in (lab/"lfs-trust").iterdir()}=={"binding"})
        need(m.tree(origin)==before and m.tree(target)==copied and {n:m.tree(lab/n) for n in forge_before}==forge_before)
        print(json.dumps({"status":"PASS","native_forge_pair":True,"fresh_lfs_exact_copy":True,"independent_inodes":True,
                          "wrong_marker_object_busy_rw_source_and_nonempty_target_refused":True,
                          "no_binding_or_ready_from_copy":True,"separate_native_binding_pass":True,
                          "no_ready_record_before_owner":True,"live":False,"physical":False},sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print(json.dumps({"status":"FAIL","phase":PHASE,"reason":type(e).__name__}));sys.exit(1)
