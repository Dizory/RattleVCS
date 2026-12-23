#!/usr/bin/env python3
"""Stage attested public dependency files and apply the text-only named overlay."""
from hashlib import sha256
from pathlib import Path,PurePosixPath
import os,re,stat,subprocess,sys

here=Path(__file__).resolve().parents[1]
experiments=here.parent
repo=experiments.parent
def relative(s):
    p=PurePosixPath(s)
    if not s or p.is_absolute() or p.as_posix()!=s or any(n in (".","..",".git") for n in p.parts):
        raise ValueError("invalid relative source path")
    return Path(s)
def checked(p,anchor,digest):
    if p.resolve(strict=True)!=p or not p.is_relative_to(anchor) or not stat.S_ISREG(p.lstat().st_mode):
        raise ValueError("unexpected physical source file")
    data=p.read_bytes()
    if len(data)>200_000 or b"\0" in data or sha256(data).hexdigest()!=digest:
        raise ValueError("public source input hash does not match")
    data.decode("utf-8")
    return data
def main(out):
    if out.is_symlink():raise ValueError("output symlink forbidden")
    out=out.resolve()
    if out.exists() or out.is_relative_to(repo):raise ValueError("choose new output outside public checkout")
    env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL="/dev/null",GIT_CONFIG_NOSYSTEM="1",GIT_CEILING_DIRECTORIES=str(out.parent))
    rows=(here/"SOURCE-BASE.tsv").read_text().splitlines()
    if rows.pop(0)!="public_source\tstaged_path\tsha256":raise ValueError("invalid reuse manifest")
    source=set();inputs={}
    for line in rows:
        origin,dest,h=line.split("\t")
        p=relative(origin);q=relative(dest)
        if origin in source or q in inputs or not re.fullmatch("[0-9a-f]{64}",h):raise ValueError("invalid manifest row")
        source.add(origin)
        inputs[q]=checked(experiments/p,experiments,h)
    out.mkdir(mode=0o700)
    for p,data in inputs.items():
        path=out/p;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);path.write_bytes(data)
    patch=here/"NAMED-OVERLAY.patch"
    cmd=["git","-c","core.autocrlf=false","-c","core.safecrlf=true","apply","--whitespace=error"]
    subprocess.run(cmd+["--check",str(patch)],cwd=out,env=env,check=True)
    subprocess.run(cmd+[str(patch)],cwd=out,env=env,check=True)
    expected=set()
    for line in (here/"SOURCE-RESULT.sha256").read_text().splitlines():
        h,dest=line.split("  ",1);q=relative(dest)
        if q in expected or not re.fullmatch("[0-9a-f]{64}",h):raise ValueError("invalid result manifest row")
        expected.add(q);checked(out/q,out,h)
    if {p.relative_to(out) for p in out.rglob("*") if not p.is_dir()}!=expected:
        raise ValueError("unexpected result file")
if __name__=="__main__":
    if len(sys.argv)!=2:raise SystemExit("usage: materialize.py NEW_DIRECTORY")
    main(Path(sys.argv[1]))
