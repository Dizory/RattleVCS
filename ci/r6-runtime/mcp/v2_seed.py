# SPDX-License-Identifier: MIT
"""CI synthetic .29-compatible data creation; no existing data or runtime."""
from pathlib import Path
from hashlib import sha256
import base64,fcntl,json,os,random,secrets,selectors,shutil,sqlite3,stat,subprocess,sys,tempfile,time
SLUG="fixture-anchor"
ENV={"PATH":"/usr/bin:/bin:/usr/local/bin","HOME":"/tmp","GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1","GIT_TERMINAL_PROMPT":"0","LC_ALL":"C.UTF-8","GIT_AUTHOR_NAME":"Fixture","GIT_AUTHOR_EMAIL":"fixture@example.invalid","GIT_COMMITTER_NAME":"Fixture","GIT_COMMITTER_EMAIL":"fixture@example.invalid"}
def require(ok,label):
    if not ok:raise AssertionError(label)

def git(where,*cmd,secret=None,ok=True,binary=False,body=None):
    conf={} if secret is None else {"GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"http.extraHeader",
                                     "GIT_CONFIG_VALUE_0":"Authorization: Basic "+secret}
    p=subprocess.run(["git","-C",str(where),*map(str,cmd)],env={**ENV,**conf},input=body,
                     capture_output=True,timeout=40)
    if ok:assert p.returncode==0,(cmd[:2],p.stderr[-1300:].decode("utf8","replace"))
    return p if not ok else p.stdout if binary else p.stdout.decode().strip()

def auth(user,token):return base64.b64encode(f"{user}:{token}".encode()).decode()

def logical(root):
    out=bytearray(b"Rattle registered offline copy census v1\0")
    def add(at,p):
        assert not at.is_symlink()
        st=at.stat()
        is_dir=stat.S_ISDIR(st.st_mode)
        assert is_dir or stat.S_ISREG(st.st_mode) and st.st_nlink==1
        assert st.st_uid==os.geteuid() and st.st_gid==os.getegid()
        raw=p.encode("ascii")
        assert len(raw)<=1024
        out.extend(b"D" if is_dir else b"F")
        out.extend(len(raw).to_bytes(2,"big"));out.extend(raw)
        out.extend(stat.S_IMODE(st.st_mode).to_bytes(4,"big"))
        if is_dir:
            assert stat.S_IMODE(st.st_mode)==0o700
            for name in sorted(at.iterdir()):
                add(name,f"{p}/{name.name}" if p else name.name)
        else:
            data=at.read_bytes();assert len(data)==st.st_size
            out.extend(len(data).to_bytes(8,"big"));out.extend(sha256(data).digest())
    add(root,"")
    return sha256(out).hexdigest()

def pair(p):
    st=p.stat();return f"{st.st_dev} {st.st_ino}"

def sync_copy(source,dest):
    shutil.copytree(source,dest,symlinks=False,copy_function=shutil.copy2)
    # Flush every new volume file/containing directory before admission.
    for dir,names,files in os.walk(dest,topdown=False):
        for n in files:
            with (Path(dir)/n).open("rb") as fd:os.fsync(fd.fileno())
        fd=os.open(dir,os.O_DIRECTORY|os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    fd=os.open(dest.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def new_file(p,value):
    with p.open("xb") as f:
        f.write(value);f.flush();os.fsync(f.fileno())
    assert stat.S_IMODE(p.stat().st_mode)==0o600

def seed_registered(root,app, before_copy=None):
    """Seed only an empty, explicitly created temporary directory."""
    assert root.is_absolute() and root.resolve()==root and not any(root.iterdir())
    app=app.resolve(strict=True)
    assert sha256((app/"forge_auth.py").read_bytes()).hexdigest()=="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
    sys.path.insert(0,str(app))
    import forge_auth,forge_boot,forge_catalogue,forge_lfs_boot
    os.umask(0o077)
    source=root/"original";copy=root/"copy";state=root/"enrollment";lfs=root/"lfs"
    for p in [source,state,lfs]:p.mkdir(mode=0o700)
    old_lease=forge_boot.prepare(source,b"synthetic registered snapshot instance")
    old_store=forge_auth.Store(source/"auth")
    secret=secrets.token_urlsafe(30)
    old_store.bootstrap("owner",secret)
    old_store.add_user("reader",secret,"reader")
    forge_catalogue.create(source,old_store,SLUG)
    forge_lfs_boot.prepare(lfs,source,"fresh")
    old_store.grant(SLUG,"reader","viewer")
    session=old_store.login("owner",secret)
    assert session
    _,pat=old_store.issue_pat("owner",SLUG,"write",1,"Preexisting owner")
    _,read=old_store.issue_pat("reader",SLUG,"read",1,"Preexisting viewer")
    w=root/"source-commits";w.mkdir(mode=0o700);git(w,"init","-q","--initial-branch=main")
    rng=random.Random(29)
    common=bytearray(rng.randbytes(26000))
    for i in range(4):
        common[i*121:i*121+70]=rng.randbytes(70)
        (w/"fixture.bin").write_bytes(common)
        (w/"README.md").write_text(f"Ordinary registered history {i}\n")
        git(w,"add","-A");git(w,"commit","-qm",f"registered fixture {i}")
    repo=source/"repos"/f"{SLUG}.git"
    initial=git(w,"rev-parse","HEAD")
    git(w,"push","-q",repo,"main","main:review")
    git(repo,"gc","--aggressive","--prune=now")
    packed=next((repo/"objects/pack").glob("*.idx"))
    lines=[r.split() for r in git(repo,"verify-pack","-v",packed).splitlines()]
    require(any(len(r)>=7 and r[1]=="blob" for r in lines),"stock gc did not produce actual blob delta")
    require(not (repo/"refs/heads/main").exists(),"initial repo should be packed")
    # Synthetic domain fixture only: seed exact .29 metadata before the
    # original and offline copy are sealed. Runtime is separately pinned.
    if before_copy is not None:
        before_copy(source,old_store,session,initial,repo)
    old=logical(source)
    sync_copy(source,copy)
    require(logical(copy)==old,"census copy not independently equal")
    active=copy/"repos"/f"{SLUG}.git"
    new_file(state/".rv-native-publish.lock",b"")
    new_file(state/".rv-private-writer.lock",b"")
    (state/"receipts").mkdir(mode=0o700)
    register=(active/".rv-forge-registration").read_text()
    nonce=(copy/"auth/.rv-lfs-instance-v1").read_text()
    new_file(state/"binding",(
      f"RattleVCS Registered isolated cutover v1\n{SLUG}\n{pair(source)}\n{pair(copy)}\n{pair(active)}\n"
      f"{pair(copy/'auth/auth.sqlite3')}\n{register}\n{nonce}{old}\n"
    ).encode())
    os.close(old_lease)
    return dict(source=source,copy=copy,state=state,lfs=lfs,repo=repo,active=active,w=w,
                initial=initial,common=bytes(common),pat=pat,read=read,session=session,old=old)
