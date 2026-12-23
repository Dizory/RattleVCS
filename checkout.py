"""Conservative local checkout. Only regular files; one caller, no outside writers."""
from contextlib import contextmanager, ExitStack
import os, stat, tempfile, shutil
from pathlib import Path
DF=os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY

@contextmanager
def parent(root, raw, made=None):
    """Anchor every worktree mutation at a directory FD; refuse symlink parents."""
    fd=os.open(root,DF); parts=raw.split(b"/")
    try:
        for i,x in enumerate(parts[:-1]):
            try:n=os.open(x,DF,dir_fd=fd)
            except FileNotFoundError:
                if made is None:raise
                os.mkdir(x,dir_fd=fd);made.append(b"/".join(parts[:i+1]));n=os.open(x,DF,dir_fd=fd)
            os.close(fd);fd=n
        yield fd,parts[-1]
    finally:os.close(fd)

def disk(r,p,lib):
    try:
        with parent(r.root,p) as (d,n):
            info=os.stat(n,dir_fd=d,follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):raise ValueError("Non-regular checkout path: "+os.fsdecode(p))
            with os.fdopen(os.open(n,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY,dir_fd=d),"rb") as f:
                info=os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode):raise ValueError("Non-regular working file")
                data=f.read(lib.LIMIT+1)
                if len(data)>lib.LIMIT:raise ValueError("Working file too large")
                return (0o100755 if info.st_mode&stat.S_IXUSR else 0o100644,r.put(b"B",data,False)),info.st_mode&0o777
    except FileNotFoundError:return None,None

def enc(v):
    if v is None:return bytes(21)
    return bytes([{0o100644:1,0o100755:2}[v[0]]])+bytes.fromhex(v[1])

def run(r,target,detach,lib,ff=False,three_way=False):
    for part in ("worktrees","REVERT_HEAD","BISECT_LOG","sequencer","info/attributes","info/sparse-checkout"):
        if os.path.lexists(r.git/part):raise ValueError("Unsupported repository state: "+part)
    for opt in ("sparsecheckout","autocrlf","ignorecase"):
        if r.cfg.has_option("core",opt) and r.cfg.get("core",opt).lower() not in ("no","false","0","off"):
            raise ValueError("Unsupported checkout option: "+opt)
    if any(r.git.glob("rv-switch-*")):raise ValueError("Unfinished checkout; preserve journal and inspect before continuing")
    ix=r.git/"index"; hp=r.git/"HEAD"
    with ExitStack() as st:
        ixlock=st.enter_context(lib.lock(ix)); hlock=st.enter_context(lib.lock(hp))
        oldname,oldref,oldid=r.head()
        if not oldid:raise ValueError("Commit before switching")
        ref=None if detach else r.git/"refs"/"heads"/lib.branch_check(target)
        locks={}
        for q in sorted({p for p in (ref,oldref) if p is not None and p!=hp}):locks[q]=st.enter_context(lib.lock(q))
        if ff and (detach or not oldname):raise ValueError("Check out a local branch before merging")
        if r.head()!=(oldname,oldref,oldid):raise ValueError("HEAD changed")
        oid=lib.oid_check(target) if detach else r.read_ref(ref)
        if not oid:raise ValueError("Unknown branch")
        three=False
        if ff:
            rel=r.ancestry(oldid,oid)
            if rel==1:
                print("Already up to date");return
            if rel==0:
                if not three_way:raise ValueError("Cannot fast-forward: histories diverge or are unrelated")
                three=True
        old=r.flat_tree(r.get_commit(oldid)[0]); new=r.flat_tree(r.get_commit(oid)[0])
        if three:
            base_oid=r.ancestry(oldid,oid,need_base=True);base=r.flat_tree(r.get_commit(base_oid)[0])
            paths=sorted(set(base)|set(old)|set(new))
            if len(paths)>100000:raise ValueError("Too many merge paths")
            packet=bytearray(b"Y")
            for path in paths:
                for v in (base.get(path),old.get(path),new.get(path)):packet.extend(enc(v))
            choices=lib.core(bytes(packet))
            if len(choices)!=len(paths) or any(v not in (0,1,2) for v in choices):raise ValueError("Unexpected native merge plan")
            conflicts=[os.fsdecode(p) for p,v in zip(paths,choices) if not v]
            if conflicts:raise ValueError("Conflicting paths (no changes made): "+", ".join(conflicts[:20]))
            merged={}
            for p,v in zip(paths,choices):
                value=(old if v==1 else new).get(p)
                if value is not None:merged[p]=value
            new=merged
        entries=r.index(); tracked={p:(v[0][6],v[1].hex()) for p,v in entries.items()}
        paths=sorted(set(old)|set(tracked)|set(new))
        if len(paths)>100000:raise ValueError("Too many checkout paths")
        keys=set(paths);wire=bytearray(b"Q");modes={}
        for p in paths:
            lib.safe_path(p);parts=p.split(b"/")
            if any(b"/".join(parts[:k]) in keys for k in range(1,len(parts))):
                raise ValueError("File/directory transition unsupported")
            if parts[-1]==b".gitattributes":raise ValueError("Checkout filters unsupported")
            current,perm=disk(r,p,lib)
            if perm is not None:modes[p]=perm
            for k in range(len(parts)):
                att=b"/".join(parts[:k]+[b".gitattributes"])
                try:
                    with parent(r.root,att) as (d,n):os.stat(n,dir_fd=d,follow_symlinks=False)
                except FileNotFoundError:continue
                raise ValueError("Local attribute filters unsupported")
            for v in (old.get(p),tracked.get(p),current,new.get(p)):wire.extend(enc(v))
        try:op=lib.core(bytes(wire))
        except ValueError as e:raise ValueError("Staged or modified file, missing tracked file, or untracked file would be overwritten") from e
        if len(op)!=len(paths) or any(v not in (1,2,3) for v in op):raise ValueError("Invalid native checkout plan")
        head=((oid if detach else "ref: refs/heads/"+target)+"\n").encode()
        stage=Path(tempfile.mkdtemp(prefix="rv-switch-",dir=r.git))
        moved=[];installed=[];made=[];index_changed=False;keep=False
        try:
            final={}; total=0
            for i,(p,act) in enumerate(zip(paths,op)):
                if p not in new:continue
                mode,obj=new[p]
                if act==1:final[p]=entries[p];continue
                tag,data=r.get(obj);total+=len(data)
                if tag!=b"B" or total>64*1024*1024:raise ValueError("64 MiB staging limit exceeded")
                tmp=stage/("new"+str(i))
                with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o777 if mode==0o100755 else 0o666),"wb") as w:
                    if p in modes:
                        perm=modes[p]&0o666
                        if mode==0o100755:perm|=(perm&0o444)>>2;perm|=0o100
                        os.fchmod(w.fileno(),perm)
                    w.write(data);w.flush();os.fsync(w.fileno())
                # Zero cached stat except mode/size. Git validates working content on first use.
                final[p]=((0,0,0,0,0,0,mode,0,0,len(data)),bytes.fromhex(obj))
            ixbytes=r.encode_index(final)
            advance=r.merge_commit(new,oldid,oid,target) if three else oid
            if ix.exists():os.link(ix,stage/"old-index",follow_symlinks=False)
            for i,(p,act) in enumerate(zip(paths,op)):
                if act==1:continue
                with parent(r.root,p,made) as (d,n):
                    if p in old:
                        bak=stage/("old"+str(i));os.rename(n,bak,src_dir_fd=d);moved.append((p,bak))
                    if act==2:
                        tmp=stage/("new"+str(i));os.link(tmp,n,dst_dir_fd=d,follow_symlinks=False);installed.append((p,tmp))
            lib.install(*ixlock,ix,ixbytes);index_changed=True
            if ff:
                # The final atomic operation advances only the current branch; symbolic HEAD stays unchanged.
                lib.install(*locks[oldref],oldref,(advance+"\n").encode())
            else:lib.install(*hlock,hp,head)
        except BaseException:
            try:
                if index_changed:
                    if (stage/"old-index").exists():os.replace(stage/"old-index",ix)
                    else:ix.unlink()
                for p,tmp in reversed(installed):
                    with parent(r.root,p) as (d,n):
                        a=os.stat(n,dir_fd=d,follow_symlinks=False);b=tmp.stat()
                        if (a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino):raise ValueError("Rollback found replaced file")
                        os.unlink(n,dir_fd=d)
                for p,bak in reversed(moved):
                    with parent(r.root,p) as (d,n):os.link(bak,n,dst_dir_fd=d,follow_symlinks=False)
                for p in reversed(made):
                    with parent(r.root,p) as (d,n):os.rmdir(n,dir_fd=d)
            except BaseException:
                keep=True
                raise ValueError("Rollback incomplete: retain journal "+str(stage))
            raise
        finally:
            if not keep:shutil.rmtree(stage)
    print((("Merged "+target+" into "+oldname+" at "+advance) if three else ("Fast-forwarded "+oldname+" to "+oid)) if ff else ("Detached at " if detach else "Switched to ")+target)

