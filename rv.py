#!/usr/bin/env python3
"""RattleVCS platform adapter: no runtime Git dependency."""
import argparse, configparser, contextlib, os, re, stat, struct, subprocess, sys, time
from pathlib import Path
from graph_links import commit_wire, tree_wire
LIMIT=16*1024*1024
ZLIMIT=LIMIT+32+65536
CORE=Path(__file__).resolve().with_name("rv-core")
OID=re.compile(r"[0-9a-f]{40}\Z")
TYPES={b"B":"blob",b"T":"tree",b"C":"commit"}
MODES={0o100644,0o100755}
RECORD=struct.Struct("!10I20sH")

def fail(message):
    raise ValueError(message)

def sha(data):
    digest=core(b"H"+data)
    if len(digest)!=20: fail("Unexpected object-ID core response")
    return digest

def core(packet):
    input_cap=ZLIMIT+1 if packet[:1]==b"D" else LIMIT+1 if packet[:1] in (b"H",b"E",b"U") else LIMIT
    if len(packet)>input_cap:
        fail("Object exceeds size limit")
    result=subprocess.run([str(CORE)],input=packet,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
    if result.returncode or not result.stdout.startswith(b"+"):
        fail("Rattle core refused object")
    output_cap=ZLIMIT if packet[:1]==b"E" else LIMIT
    if len(result.stdout)>output_cap+1:
        fail("Rattle core response exceeds size limit")
    return result.stdout[1:]

def regular(path):
    if path.is_symlink() or not path.is_file():
        fail(f"Not a regular file: {path}")

def directory(path):
    if path.is_symlink() or not path.is_dir():
        fail(f"Not a regular directory: {path}")

def read(path,limit=LIMIT):
    regular(path)
    with path.open("rb") as f:
        data=f.read(limit+1)
    if len(data)>limit:
        fail(f"File too large: {path}")
    return data

def oid_check(value):
    if not OID.fullmatch(value):
        fail("Expected full lowercase SHA-1 object ID")
    return value

def branch_check(value):
    try:
        raw=value.encode("ascii")
        if core(b"R"+raw)!=raw:raise ValueError("Unexpected branch verdict")
    except (ValueError,UnicodeError):
        fail("Unsupported local branch name")
    return value

def safe_name(name):
    if (not name or name in (b".",b"..") or name.lower()==b".git" or b"/" in name or b"\\" in name or any(x<32 or x==127 for x in name)):
        fail("Unsupported path component")
    return name

def safe_path(path):
    raw=os.fsencode(path)
    for name in raw.split(b"/"):
        safe_name(name)
    if len(raw)>=4095:
        fail("Path too long")
    return raw

@contextlib.contextmanager
def lock(path):
    """Exclusive Git-style lock; no unlink when another writer owns inode."""
    p=path.with_name(path.name+".lock")
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_NOFOLLOW",0),0o644)
    owned=os.fstat(fd)
    try:
        with os.fdopen(fd,"wb") as stream:
            yield stream,p
    finally:
        try:
            actual=p.lstat()
            if (actual.st_dev,actual.st_ino)==(owned.st_dev,owned.st_ino):
                p.unlink()
        except FileNotFoundError:
            pass

def install(stream,p,dest,content):
    stream.write(content)
    stream.flush()
    os.fsync(stream.fileno())
    owned=os.fstat(stream.fileno())
    actual=p.lstat()
    if (actual.st_dev,actual.st_ino)!=(owned.st_dev,owned.st_ino):
        fail("Lock replaced unexpectedly")
    os.replace(p,dest)

class Repo:
    def __init__(self,root=None,bare=False):
        self.root=Path.cwd() if root is None else Path(root).absolute()
        directory(self.root)
        self.git=self.root if bare else self.root/".git"
        directory(self.git)
        for part in ("objects","objects/info","refs","refs/heads"):
            directory(self.git/part)
        self.cfg=configparser.ConfigParser(interpolation=None)
        self.cfg.read_string(read(self.git/"config").decode("utf-8"))
        if self.cfg.get("core","repositoryformatversion",fallback="0")!="0":
            fail("Only SHA-1 repository format 0 supported")
        if self.cfg.has_section("extensions"):
            fail("Repository extensions unsupported")
        if self.cfg.getboolean("core","bare",fallback=False)!=bare:
            fail("Repository bare mode does not match explicit request")
        if self.cfg.has_option("core","worktree"):
            fail("Alternate worktrees unsupported")
        for sec in self.cfg.sections():
            if sec.lower().startswith("include"):
                fail("Config includes unsupported")
        for name in ("MERGE_HEAD","CHERRY_PICK_HEAD","rebase-merge","rebase-apply","objects/info/alternates","commondir","shallow"):
            p=self.git/name
            if p.exists() or p.is_symlink():
                fail(f"Unsupported repository state: {name}")
        import packed_store
        self.store=packed_store.Store(self.git/"objects"/"pack")
        self._packed_raw=None
        self._packed_parsed={}
        self.packed_refs()

    def packed_refs(self):
        path=self.git/"packed-refs"
        if os.path.lexists(self.git/"packed-refs.lock"):
            fail("Packed refs update in progress")
        if not os.path.lexists(path):
            return {}
        raw=read(path)
        if raw==self._packed_raw:
            return self._packed_parsed
        try:
            wire=core(b"F"+raw)
        except ValueError as exc:
            raise ValueError("Malformed or unsupported packed-refs") from exc
        parsed={}
        for row in wire.splitlines():
            oid,sep,name=row.partition(b" ")
            if not sep or not OID.fullmatch(oid.decode("ascii")):
                fail("Unexpected packed-refs parser response")
            parsed[name.decode("ascii")]=oid.decode("ascii")
        self._packed_raw=raw
        self._packed_parsed=parsed
        return parsed

    def head(self):
        raw=read(self.git/"HEAD")
        match=re.fullmatch(rb"ref: refs/heads/([^\n]+)\n",raw)
        if not match:
            if re.fullmatch(rb"[0-9a-f]{40}\n",raw):return None,self.git/"HEAD",raw[:-1].decode("ascii")
            fail("Unsupported HEAD")
        name=branch_check(match.group(1).decode("ascii"))
        ref=self.git/"refs"/"heads"/name
        return name,ref,self.read_ref(ref)

    def read_ref(self,ref):
        if ref.is_symlink():
            fail("Symbolic ref filesystem links unsupported")
        if not ref.exists():
            if ref.parent != self.git/"refs"/"heads": fail("Unsupported ref path")
            return self.packed_refs().get(ref.name)
        raw=read(ref)
        if not raw.endswith(b"\n"):
            fail("Malformed ref")
        return oid_check(raw[:-1].decode("ascii"))

    def object_path(self,oid):
        oid_check(oid)
        p=self.git/"objects"/oid[:2]
        if p.exists() or p.is_symlink():
            directory(p)
        return p/oid[2:]

    def get(self,oid):
        path=self.object_path(oid)
        if not os.path.lexists(path):
            found=self.store.get(oid)
            if found is None:fail("Missing object: "+oid)
            tag,body=found
            # Apply the same format validation as for a loose object; no new
            # files, Git subprocess, or conversion of packs are needed.
            if sha(core(b"P"+tag+body)).hex()!=oid:fail("Packed object ID mismatch")
            return tag,body
        compressed=read(path,ZLIMIT)
        obj=core(b"D"+compressed)
        if sha(obj).hex()!=oid:
            fail("Object SHA-1 mismatch")
        parsed=core(b"U"+obj)
        if not parsed or parsed[:1] not in TYPES:
            fail("Invalid object type")
        return parsed[:1],parsed[1:]

    def put(self,tag,body,write=True):
        obj=core(b"P"+tag+body)
        oid=sha(obj).hex()
        if not write:
            return oid
        p=self.object_path(oid)
        if not os.path.lexists(p) and self.store.has(oid):
            if self.get(oid)!=(tag,body):fail("Existing packed object differs")
            return oid
        p.parent.mkdir(exist_ok=True)
        directory(p.parent)
        if p.exists() or p.is_symlink():
            if self.get(oid)!=(tag,body):
                fail("Existing object differs")
            return oid
        with lock(p) as (f,tmp):
            if p.exists() or p.is_symlink():
                if self.get(oid)!=(tag,body):
                    fail("Existing object differs")
            else:
                install(f,tmp,p,core(b"E"+obj))
        return oid

    def workfile(self,raw):
        safe_path(raw)
        parts=os.fsdecode(raw).split("/")
        p=self.root
        for part in parts[:-1]:
            p=p/part
            directory(p)
        p=p/parts[-1]
        regular(p)
        return p

    def workdata(self,raw):
        path=self.workfile(raw)
        info=path.stat()
        mode=0o100755 if info.st_mode&stat.S_IXUSR else 0o100644
        content=read(path)
        fields=(info.st_ctime_ns//10**9,info.st_ctime_ns%10**9,info.st_mtime_ns//10**9,info.st_mtime_ns%10**9,info.st_dev,info.st_ino,mode,info.st_uid,info.st_gid,len(content))
        return tuple(v&0xFFFFFFFF for v in fields),content

    def index(self):
        path=self.git/"index"
        if not path.exists() and not path.is_symlink(): return {}
        raw=read(path)
        if len(raw)<32 or sha(raw[:-20])!=raw[-20:]: fail("Index checksum mismatch")
        wire=core(b"J"+raw[:-20])
        count=struct.unpack_from("!I",wire,0)[0]; i=4; entries={}
        for _ in range(count):
            r=RECORD.unpack_from(wire,i); i+=62
            n=r[-1]; path=wire[i:i+n]; i+=n
            entries[path]=(r[:10],r[10])
        if i!=len(wire): fail("Unexpected index core response")
        return entries

    def encode_index(self,entries):
        wire=bytearray(struct.pack("!I",len(entries)))
        for path,(fields,obj) in sorted(entries.items()):
            safe_path(path)
            wire.extend(RECORD.pack(*fields,obj,len(path))); wire.extend(path)
        out=core(b"K"+wire)
        if len(out)+20>LIMIT: fail("Index exceeds size limit")
        return out+sha(out)

    def add(self,paths):
        target=self.git/"index"
        with lock(target) as (f,tmp):
            entries=self.index()
            for path in paths:
                raw=safe_path(path)
                fields,content=self.workdata(raw)
                obj=self.put(b"B",content)
                entries[raw]=(fields,bytes.fromhex(obj))
            keys=set(entries)
            for path in keys:
                parts=path.split(b"/")
                if any(b"/".join(parts[:i]) in keys for i in range(1,len(parts))):
                    fail("Index file/directory conflict")
            install(f,tmp,target,self.encode_index(entries))

    def tree(self,entries):
        root={}
        for path,(fields,obj) in entries.items():
            safe_path(path)
            tag,_=self.get(obj.hex())
            if tag!=b"B":
                fail("Index entry is not a blob")
            parts=path.split(b"/")
            cur=root
            for part in parts[:-1]:
                cur=cur.setdefault(part,{})
                if not isinstance(cur,dict):
                    fail("Index file/directory conflict")
            if parts[-1] in cur:
                fail("Index file/directory conflict")
            cur[parts[-1]]=(fields[6],obj)
        def encode(node,depth=0):
            if depth>64:
                fail("Tree depth exceeds limit")
            rows=[]
            for name,child in node.items():
                if isinstance(child,dict):
                    mode=b"40000"
                    obj=bytes.fromhex(encode(child,depth+1))
                    key=name+b"/"
                else:
                    mode=f"{child[0]:o}".encode()
                    obj=child[1]
                    key=name
                rows.append((key,mode+b" "+name+b"\0"+obj))
            body=b"".join(row for _,row in sorted(rows))
            return self.put(b"T",body)
        return encode(root)

    def parse_tree(self,body):
        for mode,name,target in tree_wire(body,core):
            yield mode,name,target.hex()

    def get_commit(self,oid):
        tag,body=self.get(oid)
        if tag!=b"C":
            fail("Ref does not point to a commit")
        tree,parents,message=commit_wire(body,core)
        return tree.hex(),[p.hex() for p in parents],message

    def ancestry(self,old,new,need_base=False):
        # Serialize verified loose commits in parent-first order. Rattle decides
        # reachability through every parent, including non-first merge parents.
        done={}; active=set(); rows=bytearray()
        for tip in (old,new):
            stack=[(tip,None)]
            while stack:
                node,parents=stack.pop()
                if node in done: continue
                if parents is None:
                    if node in active: fail("Cyclic commit graph")
                    if len(done)+len(active)>=10000: fail("Commit graph exceeds 10000 nodes")
                    active.add(node); parents=self.get_commit(node)[1]
                    stack.append((node,parents))
                    stack.extend((p,None) for p in reversed(parents) if p not in done)
                else:
                    active.remove(node); done[node]=len(done)
                    rows.append(len(parents))
                    for p in sorted(done[p] for p in parents): rows.extend(struct.pack("!H",p))
        if need_base:
            try: raw=core(b"B"+struct.pack("!HH",done[old],done[new])+rows)
            except ValueError as exc:raise ValueError("No unique merge base (unrelated or criss-cross history)") from exc
            if len(raw)!=2: fail("Invalid Rattle merge-base response")
            pos=struct.unpack("!H",raw)[0]
            if pos>=len(done):fail("Merge-base index out of bounds")
            return list(done)[pos]
        result=core(b"G"+struct.pack("!HH",done[old],done[new])+rows)
        if result not in (bytes([0]),bytes([1]),bytes([2])): fail("Invalid Rattle graph verdict")
        return result[0]

    def flat_tree(self,oid):
        result={}
        def visit(oid,prefix=b"",depth=0):
            if depth>64:
                fail("Tree depth exceeds limit")
            tag,body=self.get(oid)
            if tag!=b"T":
                fail("Tree entry points to non-tree object")
            for mode,name,child in self.parse_tree(body):
                path=prefix+name
                safe_path(path)
                if mode==b"40000":
                    visit(child,path+b"/",depth+1)
                else:
                    ct,_=self.get(child)
                    if ct!=b"B":
                        fail("Tree file points to non-blob object")
                    result[path]=(int(mode,8),child)
                    if len(result)>100000:
                        fail("Tree has too many files")
        visit(oid)
        return result

    def identity(self,role):
        name=os.environ.get(f"GIT_{role}_NAME",self.cfg.get("user","name",fallback=""))
        email=os.environ.get(f"GIT_{role}_EMAIL",self.cfg.get("user","email",fallback=""))
        if not name or not email or any(c in name+email for c in "\r\n<>\0"):
            fail("Set GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL, or configure user.name and user.email locally")
        return f"{name} <{email}> {int(time.time())} +0000".encode()

    def commit(self,message):
        if not message or "\0" in message:
            fail("Commit message must be nonempty")
        name,ref,previous=self.head()
        with lock(self.git/"index"),lock(ref) as (f,tmp):
            if self.head()!=(name,ref,previous):
                fail("HEAD changed")
            entries=self.index()
            tree=self.tree(entries)
            body=f"tree {tree}\n".encode()
            if previous:
                old_tree,_,_=self.get_commit(previous)
                if old_tree==tree:
                    fail("Nothing staged to commit")
                body+=f"parent {previous}\n".encode()
            body+=b"author "+self.identity("AUTHOR")+b"\n"
            if "GIT_COMMITTER_NAME" not in os.environ and "GIT_COMMITTER_EMAIL" not in os.environ and not self.cfg.has_option("user","name"):
                body+=b"committer "+self.identity("AUTHOR")+b"\n"
            else:
                body+=b"committer "+self.identity("COMMITTER")+b"\n"
            body+=b"\n"+message.encode("utf-8")+b"\n"
            oid=self.put(b"C",body)
            if self.head()!=(name,ref,previous):
                fail("HEAD changed before ref update")
            install(f,tmp,ref,(oid+"\n").encode())
        print(oid)

    def merge_commit(self,files,old,new,target):
        entries={p:((0,0,0,0,0,0,v[0],0,0,0),bytes.fromhex(v[1])) for p,v in files.items()}
        tree=self.tree(entries)
        author=self.identity("AUTHOR")
        committer=author if "GIT_COMMITTER_NAME" not in os.environ and "GIT_COMMITTER_EMAIL" not in os.environ and not self.cfg.has_option("user","name") else self.identity("COMMITTER")
        body=f"tree {tree}\nparent {old}\nparent {new}\n".encode()+b"author "+author+b"\ncommitter "+committer+b"\n\nMerge branch '"+target.encode("ascii")+b"'\n"
        return self.put(b"C",body)

    def log(self):
        _,_,oid=self.head()
        seen=set()
        while oid:
            if oid in seen or len(seen)>=10000:
                fail("Cyclic or oversized history")
            seen.add(oid)
            _,parents,message=self.get_commit(oid)
            print("commit",oid)
            print(message.decode("utf-8",errors="replace").rstrip("\n"))
            oid=parents[0] if parents else None

    def status(self):
        _,_,oid=self.head()
        committed=self.flat_tree(self.get_commit(oid)[0]) if oid else {}
        entries=self.index()
        staged={p:(fields[6],obj.hex()) for p,(fields,obj) in entries.items()}
        changed=False
        for path in sorted(committed.keys()|staged.keys()):
            old,new=committed.get(path),staged.get(path)
            x=" "
            if old!=new:
                x="A" if old is None else "D" if new is None else "M"
            y=" "
            if new is not None:
                work=self.root
                for part in os.fsdecode(path).split("/"):
                    work=work/part
                    if work.is_symlink():
                        fail(f"Symlink unsupported: {work}")
                if not work.exists():
                    y="D"
                else:
                    fields,content=self.workdata(path)
                    actual=(fields[6],self.put(b"B",content,False))
                    if actual!=new:
                        y="M"
            if x!=" " or y!=" ":
                changed=True
                print(x+y,os.fsdecode(path))
        for base,dirs,names in os.walk(self.root,followlinks=False):
            base=Path(base)
            if base==self.root and ".git" in dirs:
                dirs.remove(".git")
            for name in sorted(dirs+names):
                p=base/name
                if p.is_symlink():
                    fail(f"Symlink unsupported: {p}")
            dirs.sort()
            for name in sorted(names):
                p=safe_path(os.fsencode((base/name).relative_to(self.root)))
                if p not in staged:
                    regular(base/name)
                    print("??",os.fsdecode(p))
                    changed=True
        if not changed:
            print("clean")

    def branch(self,name):
        current,_,oid=self.head()
        if name is None:
            root=self.git/"refs"/"heads"
            names=set(self.packed_refs())
            for ref in root.iterdir():
                branch_check(ref.name)
                self.read_ref(ref)
                names.add(ref.name)
            for name in sorted(names):
                print("* " if name==current else "  ",name,sep="")
            return
        branch_check(name)
        if oid is None:
            fail("Cannot branch before first commit")
        self.get_commit(oid)
        ref=self.git/"refs"/"heads"/name
        with lock(ref) as (f,tmp):
            if self.read_ref(ref) is not None:
                fail("Branch already exists")
            install(f,tmp,ref,(oid+"\n").encode())

def init(branch,bare_path=None):
    directory(Path.cwd())
    branch_check(branch)
    p=Path(".git") if bare_path is None else Path(bare_path)
    p.mkdir()
    for name in ("objects","objects/info","objects/pack","refs","refs/heads","refs/tags"):
        (p/name).mkdir()
    (p/"HEAD").write_text(f"ref: refs/heads/{branch}\n")
    (p/"config").write_text("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = "+("false" if bare_path is None else "true")+"\n\tlogallrefupdates = false\n")
    print("Initialized empty RattleVCS repository")

def main():
    parser=argparse.ArgumentParser(prog="rv")
    sub=parser.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("init")
    s.add_argument("-b","--initial-branch",default="main")
    s=sub.add_parser("init-bare",help="Create a dedicated, new server repo directory")
    s.add_argument("path")
    s.add_argument("-b","--initial-branch",default="main")
    s=sub.add_parser("seed-bare",help="Copy one reachable local branch to a NEW bare repo without modifying the source")
    s.add_argument("source");s.add_argument("branch");s.add_argument("destination");s.add_argument("--source-bare",action="store_true")
    s=sub.add_parser("add")
    s.add_argument("paths",nargs="+")
    s=sub.add_parser("commit")
    s.add_argument("-m","--message",required=True)
    sub.add_parser("status")
    sub.add_parser("log")
    s=sub.add_parser("branch")
    s.add_argument("name",nargs="?")
    for name in ("switch","checkout"):
        s=sub.add_parser(name);s.add_argument("--detach",action="store_true");s.add_argument("target")
    s=sub.add_parser("merge",description="File-level three-way merge; refuses conflicts before writing")
    s.add_argument("--ff-only",action="store_true",help="Refuse divergent histories")
    s.add_argument("target",help="A local branch name")
    s=sub.add_parser("pack-objects",help="Write the reachable graph of a local branch to stdout")
    s.add_argument("branch")
    sub.add_parser("index-pack",help="Read a complete pack on stdin and write the validated IDX to stdout")
    s=sub.add_parser("hash-object")
    s.add_argument("-w",action="store_true")
    s.add_argument("path")
    s=sub.add_parser("cat-file")
    s.add_argument("mode",choices=["type","pretty","size"])
    s.add_argument("oid")
    a=parser.parse_args()
    if a.cmd in ("init","init-bare"):
        init(a.initial_branch,None if a.cmd=="init" else a.path)
        return
    if a.cmd=="seed-bare":
        from server_setup import seed
        seed(a.source,a.branch,a.destination,a.source_bare,sys.modules[__name__]);return
    if a.cmd=="index-pack":
        import transport_io
        raw=sys.stdin.buffer.read(transport_io.PACK_LIMIT+1)
        sys.stdout.buffer.write(transport_io.make_index(raw));return
    r=Repo()
    if a.cmd=="pack-objects":
        import transport_io
        tip=r.read_ref(r.git/"refs"/"heads"/branch_check(a.branch))
        if not tip:fail("Unknown branch")
        sys.stdout.buffer.write(transport_io.export(r,[tip]))
    elif a.cmd=="add":
        r.add(a.paths)
    elif a.cmd=="commit":
        r.commit(a.message)
    elif a.cmd=="status":
        r.status()
    elif a.cmd=="log":
        r.log()
    elif a.cmd=="branch":
        r.branch(a.name)
    elif a.cmd in ("switch","checkout"):
        import checkout
        det=a.detach or (a.cmd=="checkout" and OID.fullmatch(a.target) and r.read_ref(r.git/"refs"/"heads"/a.target) is None)
        checkout.run(r,a.target,det,sys.modules[__name__])
    elif a.cmd=="merge":
        import checkout
        checkout.run(r,a.target,False,sys.modules[__name__],ff=True,three_way=not a.ff_only)
    elif a.cmd=="hash-object":
        _,content=r.workdata(safe_path(a.path))
        print(r.put(b"B",content,a.w))
    elif a.cmd=="cat-file":
        tag,body=r.get(a.oid)
        if a.mode=="type":
            print(TYPES[tag])
        elif a.mode=="size":
            print(len(body))
        elif tag==b"T":
            for mode,name,obj in r.parse_tree(body):
                typ="tree" if mode==b"40000" else "blob"
                print(mode.decode(),typ,obj+"\t"+os.fsdecode(name))
        else:
            sys.stdout.buffer.write(body)

if __name__=="__main__":
    try:
        main()
    except (ValueError,OSError,configparser.Error,subprocess.SubprocessError,UnicodeError) as error:
        print(f"rv: {error}",file=sys.stderr)
        sys.exit(1)
