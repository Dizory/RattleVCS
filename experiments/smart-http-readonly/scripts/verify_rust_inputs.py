#!/usr/bin/env python3
"""Verify pinned, already-local Rust distribution and executable/sysroot bytes."""
import argparse
from hashlib import file_digest
from pathlib import Path,PurePosixPath
import stat,tarfile

COMPONENTS={
    ("rustc","x86_64-unknown-linux-gnu"):"92a5c532b9e87912190128704e0d65825912e3b08a6ee9203c4068d6d1df62c4",
    ("cargo","x86_64-unknown-linux-gnu"):"7373132c13e394755d15f01bda4374af59b4daef01b12a83cb3df3f3be38e289",
    ("rust-std","x86_64-unknown-linux-gnu"):"0aaeffba85359503f874315cd08e0ae8490275d14b41470d36d4fa57fd085916",
    ("rust-std","aarch64-unknown-linux-musl"):"6c43b9165de9fd3b92ca371fd09cf725846557e2a8881b7b2557f674fa5e08ae",
    ("rust-std","aarch64-unknown-linux-gnu"):"760fa132058ed45a67d0cd7d04638fde86fd26adc563dff1a3e6d97d300446ff",
}

def need(ok, label):
    if not ok:raise ValueError("Rust toolchain input refused: "+label)

def digest(p):
    need(stat.S_ISREG(p.lstat().st_mode),p.name)
    with p.open("rb") as r:return file_digest(r,"sha256").hexdigest()

def verify(dist,root,arm):
    targets={"x86_64-unknown-linux-gnu"}
    if arm:targets.update({"aarch64-unknown-linux-musl","aarch64-unknown-linux-gnu"})
    observed=set()
    for (package,target),wanted in COMPONENTS.items():
        if target not in targets:continue
        title=f"{package}-1.85.1-{target}"
        archive=dist/(title+".tar.xz")
        need(digest(archive)==wanted,title)
        component=package if package!="rust-std" else f"rust-std-{target}"
        with tarfile.open(archive,mode="r|xz") as f:
            for m in f:
                path=PurePosixPath(m.name)
                parts=path.parts
                if len(parts)<4 or parts[:2]!=(title,component) or parts[2] not in {"bin","lib","libexec"}:
                    continue
                tail=parts[2:]
                need(all(x not in {".",".."} for x in tail),title)
                if m.isdir():continue
                n=PurePosixPath(*tail).as_posix()
                dst=root.joinpath(*tail)
                if m.issym():
                    need(dst.is_symlink() and str(dst.readlink())==m.linkname,n)
                    resolved=dst.resolve(strict=True)
                    need(resolved.is_relative_to(root),n)
                    observed.add(n)
                    continue
                need(m.isreg(),n)
                archived=f.extractfile(m)
                need(archived is not None,n)
                with archived:
                    expected=file_digest(archived,"sha256").hexdigest()
                need(dst.resolve(strict=True).is_relative_to(root) and digest(dst)==expected,n)
                observed.add(n)
    need({"bin/rustc","bin/rustdoc","bin/cargo","lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"}<=observed,"installed native compiler/linker")
    for t in targets:
        need(any(n.startswith("lib/rustlib/"+t+"/lib/libstd-") for n in observed),"installed "+t)
    print(f"Pinned Rust 1.85.1: verified local archives and {len(observed)} installed execution/sysroot files")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("dist",type=Path);p.add_argument("root",type=Path)
    p.add_argument("--arm64",action="store_true")
    a=p.parse_args()
    verify(a.dist.resolve(strict=True),a.root.resolve(strict=True),a.arm64)
