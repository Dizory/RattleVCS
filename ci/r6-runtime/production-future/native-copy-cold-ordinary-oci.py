#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Isolated test only; synthetic schema6 PAT, no real migration or external access."""
import fcntl, hashlib, importlib.util, json, os, re, sqlite3, subprocess, sys, tempfile
from pathlib import Path
helper=Path(__file__).with_name("native-copy-fresh-oci.py")
if hashlib.sha256(helper.read_bytes()).hexdigest()!="c458af47e258e581b41d7116cbfca6e8fce9464718d6f68b37a80ba8c29a4c95":
    raise SystemExit("helper pin refused")
spec=importlib.util.spec_from_file_location("fresh",helper)
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
m=f.m;need=f.need
PHASE="initial"
def new(root,image):
    root.mkdir(mode=0o700)
    legacy=f.create_pair(root,image,seed_pat=True)
    os.rename(root/"birth/instance/lfs",root/"lfs-original")
    (root/"lfs-copy").mkdir(mode=0o700);os.chown(root/"lfs-copy",m.UID,m.UID)
    return legacy
def snapshots(root):
    return {n:m.tree(root/n) for n in ("legacy","active","journal","control","lfs-original","lfs-copy")}
def invoke(root,image,op="copy-cold-ordinary",*,permit=False,ro=True,expect=True):
    args=["docker","--host",m.SOCKET,"run","--rm",*m.flags(),
          *m.bind(root/"legacy",m.BASE+"legacy",ro),
          *m.bind(root/"active",m.BASE+"active"),
          *m.bind(root/"journal",m.BASE+"journal"),
          *m.bind(root/"control",m.BASE+"control"),
          *m.bind(root/"lfs-original",m.BASE+"lfs-original",True),
          *m.bind(root/"lfs-copy",m.BASE+"lfs-copy"),
          *m.bind(root/"paired","/etc/rattlevcs/paired-volumes.v1",True)]
    if permit:args+=m.bind(root/"cold-permit","/etc/rattlevcs/cold-ordinary.v1",True)
    args+=["--entrypoint",m.BIN+"rv-enroll",image,op,
           *[m.BASE+n for n in ("legacy","active","journal","control","lfs-original","lfs-copy")],m.SLUG]
    r=subprocess.run(list(map(str,args)),env=m.ENV,capture_output=True,timeout=50)
    need((r.returncode==0)==expect)
    return r.stdout
def write_permit(root,raw):
    p=root/"cold-permit";p.write_bytes(raw);p.chmod(0o444)
def row(db):
    uri=db.as_uri()+"?mode=ro"
    with sqlite3.connect(uri,uri=True) as c:
        data=c.execute("SELECT * FROM personal_tokens").fetchall()
        need(len(data)==1)
        return data
def main():
    global PHASE
    need(os.geteuid()==0 and len(sys.argv)==3)
    image,mf=sys.argv[1:]
    need(re.fullmatch("sha256:[a-f0-9]{64}",image) and re.fullmatch("[a-f0-9]{64}",mf))
    with tempfile.TemporaryDirectory(prefix="rv-copy-cold-oci.",dir="/tmp") as t:
        root=Path(t);f.pin_image(image,mf,root)
        lab=root/"positive";legacy=new(lab,image);before=snapshots(lab)
        PHASE="inspect_no_writes"
        approval=invoke(lab,image,"inspect-cold-ordinary")
        need(snapshots(lab)==before)
        lines=approval.decode().splitlines()
        need(len(lines)==11 and lines[:3]==["RATTLEVCS-RUST-COLD-ORDINARY-V1","uid 65532","slug "+m.SLUG])
        need(all(re.fullmatch(k+r" [a-f0-9]{64}",v) for k,v in zip(("forge","lfs"),lines[3:5])))
        for i,k in enumerate(("legacy","active","journal","control","lfs-original","lfs-copy"),5):
            s=(lab/k).stat();need(lines[i]==f"{k} {s.st_dev} {s.st_ino}")
        PHASE="missing_permit"
        invoke(lab,image,expect=False);need(snapshots(lab)==before)
        for label,idx,replacement in (("bad_slug",2,"slug elsewhere"),("bad_digest",3,"forge "+"0"*64),
                                       ("bad_lfs_digest",4,"lfs "+"0"*64),("bad_identity",10,"lfs-copy 1 1")):
            PHASE=label;altered=lines[:];altered[idx]=replacement
            write_permit(lab,("\n".join(altered)+"\n").encode())
            invoke(lab,image,permit=True,expect=False);need(snapshots(lab)==before)
        write_permit(lab,approval)
        PHASE="unsafe_root_grant"
        (lab/"cold-permit").chmod(0o666)
        invoke(lab,image,permit=True,expect=False);need(snapshots(lab)==before)
        (lab/"cold-permit").chmod(0o444)
        PHASE="writable_legacy"
        invoke(lab,image,permit=True,ro=False,expect=False);need(snapshots(lab)==before)
        PHASE="busy_lfs"
        with (lab/"lfs-original/store/.rv-lfs-writer.lock").open("rb") as l:
            fcntl.flock(l,fcntl.LOCK_EX|fcntl.LOCK_NB)
            invoke(lab,image,permit=True,expect=False);need(snapshots(lab)==before)
        PHASE="copy_used_auth"
        want=row(legacy/"auth/auth.sqlite3")
        invoke(lab,image,permit=True)
        after=snapshots(lab)
        need(after["active"]==before["legacy"])
        need(all(after[k]==before[k] for k in before if k!="active"))
        need(row(lab/"active/auth/auth.sqlite3")==want)
        for rel in before["legacy"]:
            a=(legacy/rel).stat();b=(lab/"active"/rel).stat()
            need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino))
        PHASE="repeat_denied"
        invoke(lab,image,permit=True,expect=False);need(snapshots(lab)==after)
        PHASE="independent_preflight"
        f.invoke(lab,image,op="preflight-pair");need(snapshots(lab)==after)
        for variant in ("extra_member","large_pack","lfs_has_objects"):
            PHASE=variant;bad=root/variant;old=new(bad,image)
            if variant=="extra_member":
                p=old/"repos/extra.git";p.mkdir(mode=0o700);os.chown(p,m.UID,m.UID)
            elif variant=="large_pack":
                p=next((old/"repos"/(m.SLUG+".git")/"objects/pack").glob("*.pack"))
                p.chmod(0o600)
                with p.open("ab") as h:h.truncate(513*1024)
            else:
                p=bad/"lfs-original/store/repos"/m.SLUG;p.mkdir(mode=0o700);os.chown(p,m.UID,m.UID)
            no=snapshots(bad);invoke(bad,image,"inspect-cold-ordinary",expect=False);need(snapshots(bad)==no)
        print(json.dumps({"status":"PASS","synthetic_existing_pat_preserved":True,
                          "exact_six_volume_and_both_digest_permit_required":True,
                          "multi_large_nonempty_lfs_refused":True,"independent_preflight":True,
                          "no_automatic_pair":True,"live":False,"physical":False},sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print(json.dumps({"status":"FAIL","phase":PHASE,"reason":type(e).__name__}));sys.exit(1)
