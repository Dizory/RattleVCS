"""Recover publication of a proven new repository, never import an arbitrary directory."""
import os
import re
import secrets
from pathlib import Path
import forge_auth
import forge_git
import private_boot

STAGE=".creating-repository"
DONE=".created-repository"
MARK=".rv-forge-registration"

def check(b):
    if not b: raise RuntimeError("Interrupted Forge repository transaction; no adoption or deletion")
def _finish(root,store):
    stage=root/STAGE
    private_boot.check_dir(stage)
    check({p.name for p in stage.iterdir()}=={"intent","repos","ready"})
    raw=private_boot.read(stage/"intent",180)
    slug,nonce=raw.decode("ascii").split(":")
    check(forge_auth.good_slug(slug) and re.fullmatch(r"[a-f0-9]{64}",nonce))
    check(private_boot.read(stage/"ready",160)==raw)
    src=stage/"repos"/(slug+".git");dst=root/"repos"/(slug+".git")
    private_boot.check_dir(stage/"repos")
    has_src,has_dst=os.path.lexists(src),os.path.lexists(dst)
    check(has_src != has_dst)
    check({p.name for p in (stage/"repos").iterdir()}==({src.name} if has_src else set()))
    repo=src if has_src else dst
    private_boot.check_dir(repo)
    check(private_boot.read(repo/MARK,160)==raw)
    if has_src:
        check(slug not in store.repos())
        os.rename(src,dst);private_boot.sync_dir(root/"repos");private_boot.sync_dir(stage/"repos")
    if slug not in store.repos():store.register_repo(slug)
    check(not os.path.lexists(root/DONE))
    os.rename(stage,root/DONE);private_boot.sync_dir(root)
    _drain(root)
def _drain(root):
    done=root/DONE
    private_boot.check_dir(done)
    check({p.name for p in done.iterdir()}<={"intent","repos","ready"})
    for n in ("intent","ready"):
        p=done/n
        if os.path.lexists(p):
            private_boot.read(p,160);p.unlink()
    p=done/"repos"
    if os.path.lexists(p):
        private_boot.check_dir(p);p.rmdir()
    done.rmdir();private_boot.sync_dir(root)
def recover(root,store):
    if os.path.lexists(root/DONE):_drain(root)
    if os.path.lexists(root/STAGE):_finish(root,store)
def create(root,store,slug):
    root=Path(root)
    if not forge_auth.good_slug(slug):raise ValueError("Invalid repository slug")
    recover(root,store)
    if slug in store.repos() or os.path.lexists(root/"repos"/(slug+".git")):raise ValueError("Name unavailable")
    stage=root/STAGE; stage.mkdir(mode=0o700);private_boot.sync_dir(root)
    raw=(slug+":"+secrets.token_hex(32)).encode("ascii")
    private_boot.write(stage/"intent",raw)
    repo=forge_git.create(stage,slug)
    private_boot.write(repo/MARK,raw);private_boot.sync_dir(repo)
    private_boot.write(stage/"ready",raw);private_boot.sync_dir(stage)
    _finish(root,store)
