#!/usr/bin/env python3
"""Verify local Debian files and prepare a fresh ARM GNU SDK plus independent QEMU inputs."""
import argparse
from hashlib import file_digest
import lzma
from pathlib import Path
import re
import stat
import subprocess
import tempfile

def need(ok,label):
    if not ok:raise ValueError("Debian signed input refused: "+label)

def digest(p):
    need(stat.S_ISREG(p.lstat().st_mode) and p.stat().st_nlink==1,p.name)
    with p.open("rb") as f:return file_digest(f,"sha256").hexdigest()

def signed_index(area,arch,key):
    release,signature,index=(area/i for i in ("Release","Release.gpg","Packages.xz"))
    with tempfile.TemporaryDirectory() as home:
        r=subprocess.run(["gpg","--no-options","--homedir",home,"--no-default-keyring","--keyring",str(key),"--batch","--status-fd","1","--verify",
                          str(signature),str(release)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        need(r.returncode==0 and b"[GNUPG:] VALIDSIG " in r.stdout,"release signature")
    text=release.read_text()
    need("\nCodename: trixie\n" in text and text.startswith("Origin: Debian\n"),"Debian trixie only")
    wanted=re.findall(r"^ ([0-9a-f]{64}) +([0-9]+) +main/binary-"+arch+r"/Packages\.xz$",text,re.M)
    need(len(wanted)==1 and index.stat().st_size==int(wanted[0][1]) and digest(index)==wanted[0][0],"Packages.xz")
    seen=set()
    stanza={}
    with lzma.open(index,"rt") as inp:
        for line in inp:
            if line=="\n":
                if stanza.get("SHA256") and stanza.get("Filename"):
                    n=Path(stanza["Filename"]).name
                    if n in NAMES and stanza.get("Architecture") in {arch,"all"}:
                        h,size=NAMES[n][2],int(stanza["Size"])
                        need(stanza["SHA256"]==h and size>0,n)
                        seen.add((n,size))
                stanza={}
            elif line[0] not in "\r\n \t":
                field,_,val=line.rstrip("\n").partition(": ")
                if field in {"SHA256","Filename","Architecture","Size"}:
                    stanza[field]=val
    return dict(seen)

# Rehearsed historical Debian 13.8 package set, not a recommendation to pin a deployed OS.
NAMES={}
for line in (Path(__file__).resolve().parent/"arm-debian-pins.tsv").read_text().splitlines():
    if line.startswith("#"):continue
    arch,to,h,n=line.split()
    need(n not in NAMES and re.fullmatch(r"[A-Za-z0-9_+.~\-]+\.deb",n) and re.fullmatch("[0-9a-f]{64}",h),n)
    NAMES[n]=(arch,to,h)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("amd64","arm64","packages","output"):p.add_argument(n,type=Path)
    p.add_argument("--keyring",type=Path,default=Path("/usr/share/keyrings/debian-archive-keyring.gpg"))
    a=p.parse_args()
    indexes={arch:signed_index(getattr(a,arch).resolve(strict=True),arch,a.keyring.resolve(strict=True))
             for arch in ("amd64","arm64")}
    approved={}
    for n,(arch,to,h) in NAMES.items():
        path=a.packages/n
        if to=="qemu":path=getattr(a,arch)/n
        need(n in indexes[arch] and digest(path)==h and path.stat().st_size==indexes[arch][n],n)
        approved[n]=path.resolve(strict=True)
    a.output.mkdir(mode=0o700)
    for name in ("sysroot","tools","qemu"):(a.output/name).mkdir(mode=0o700)
    for n,(arch,to,_) in NAMES.items():
        src=approved[n]
        if to!="qemu":
            subprocess.run(["dpkg-deb","-x",str(src),str(a.output/to)],check=True)
            continue
        binary={"amd64":"aarch64","arm64":"x86_64"}[arch]
        with (a.output/"qemu"/("qemu-"+binary)).open("xb") as dst:
            with subprocess.Popen(["dpkg-deb","--fsys-tarfile",str(src)],stdout=subprocess.PIPE) as r:
                with subprocess.Popen(["tar","-xOf","-","./usr/bin/qemu-"+binary],stdin=r.stdout,stdout=dst) as t:
                    r.stdout.close()
                    need(t.wait()==0 and r.wait()==0,"qemu-"+binary)
        dst=Path(dst.name)
        dst.chmod(0o500)
    # dpkg-deb extracts package payloads, not Debian's system-level
    # merged-/usr base-files setup. Linker scripts and PT_INTERP use /lib.
    sysroot=a.output/"sysroot"
    need((sysroot/"usr/lib").resolve(strict=True).is_relative_to(sysroot.resolve()),"ARM usr/lib")
    (sysroot/"lib").symlink_to("usr/lib",target_is_directory=True)
    linker=a.output/"ld-cross"
    linker.write_bytes((Path(__file__).resolve().parent/"ld-cross.sh").read_bytes())
    linker.chmod(0o500)
    print("Verified Debian archive signature, package indexes and exact package bytes for ARM SDK/QEMU")

if __name__=="__main__":main()
