"""One-branch seed into a new private bare repo. Never deletes the input or destination."""
import os
from pathlib import Path
import transport_io
def seed(source,branch,destination,source_bare,lib):
    src=Path(source).resolve(strict=True); dest=Path(destination).absolute()
    name=lib.branch_check(branch)
    if os.path.lexists(dest):raise ValueError("Destination must not exist")
    parent=dest.parent.resolve(strict=True)
    lib.directory(parent)
    resolved=parent/dest.name
    if resolved==src or resolved.is_relative_to(src):raise ValueError("Destination may not be inside the source")
    repo=lib.Repo(src,bare=source_bare);tip=repo.read_ref(repo.git/'refs'/'heads'/name)
    if not tip:raise ValueError("Source branch not found")
    pack=transport_io.export(repo,[tip]);idx=transport_io.make_index(pack)
    # Verify inputs before creating anything; new bare path is reserved by exclusive mkdir.
    # No force/replacement and no recursive cleanup. On failure original always remains unchanged.
    old_umask=os.umask(0o077)
    try:lib.init(name,resolved)
    finally:os.umask(old_umask)
    prefix='pack-'+pack[-20:].hex()
    for ext,data in [('pack',pack),('idx',idx)]:
        path=resolved/'objects'/'pack'/(prefix+'.'+ext)
        with lib.lock(path) as (f,tmp):lib.install(f,tmp,path,data)
    result=lib.Repo(resolved,bare=True)
    if result.get_commit(tip)!=repo.get_commit(tip):raise ValueError("Seed readback mismatch")
    ref=resolved/'refs'/'heads'/name
    with lib.lock(ref) as (f,tmp):lib.install(f,tmp,ref,(tip+'\n').encode())
    print("Seeded "+name+" at "+tip+"; source unchanged")
