#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Map pinned SQLite into a throwaway private CI mount namespace only.
Usage: private-sqlite.py LIBRARY FIXTURE_SCRIPT NATIVE_BIN_DIRECTORY [FIXTURE_ARGS...]
No host package, loader config, production paths or permission changes.
"""
import hashlib,os,re,runpy,stat,subprocess,sys
from pathlib import Path
SOURCE_ID="2026-12-07 14:18:39 c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985"
VERSION=3055000
ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin","LC_ALL":"C","HOME":"/tmp"}
def need(ok,name):
    if not ok: raise AssertionError(name)
def cmd(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,env=ENV,timeout=15)
    need(p.returncode==0,"command_"+Path(str(args[0])).name)
    return p.stdout.decode("utf-8","strict")
def hash_file(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def sqlite_path(binfile):
    listing=cmd("ldd",binfile)
    need("not found" not in listing,"native_dependency_missing")
    rows=re.findall(r"^\s*libsqlite3\.so\.0\s+=>\s+(\S+)",listing,re.M)
    if not rows:return None
    need(len(rows)==1,"single_sqlite_link")
    p=Path(rows[0]).resolve(strict=True)
    need(p.is_absolute() and p.is_file() and (p.is_relative_to("/usr/lib") or p.is_relative_to("/lib")),"system_sqlite_target")
    tags=cmd("readelf","-d",binfile)
    need("(RPATH)" not in tags and "(RUNPATH)" not in tags,"unmodified_native_loader_path")
    return p
def run():
    need(len(sys.argv)>=4 and os.geteuid()!=0 and os.getpid()==1,"private_nonroot_pid1_required")
    need({line.partition(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines() if ":" in line}=={"lo"},"loopback_only")
    library=Path(sys.argv[1]).resolve(strict=True);script=Path(sys.argv[2]).resolve(strict=True)
    bins=Path(sys.argv[3]).resolve(strict=True)
    m=library.stat()
    need(library.is_file() and not Path(sys.argv[1]).is_symlink() and m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode)==0o555 and m.st_nlink==1,"private_verified_library")
    expected=(library.parent/"libsqlite3.so.0.sha256").read_text().split()
    need(len(expected)==2 and re.fullmatch(r"[a-f0-9]{64}",expected[0]) and expected[1]=="libsqlite3.so.0" and hash_file(library)==expected[0],"verified_library_sha256")
    original=sqlite_path(bins/"rv-enroll")
    need(original is not None,"native_enroll_sqlite_link")
    for n in ("rv-instance-init","rv-owner-service","rv-mcp-reader","rv-browser","rv-rust-collab","rv-webhook-event-next"):
        need(sqlite_path(bins/n)==original,"same_sqlite_resolution_"+n)
    # Force non-propagation even if called from a runner with another default.
    cmd("mount","--make-rprivate","/")
    need(original!=library and original.stat().st_ino!=m.st_ino,"independent_library")
    cmd("mount","--bind",library,original)
    try:
        cmd("mount","-o","remount,bind,ro",original)
        mounted=original.stat()
        need((mounted.st_dev,mounted.st_ino)==(m.st_dev,m.st_ino) and hash_file(original)==expected[0],"readonly_private_sqlite_inode")
        rows=[r.split() for r in Path("/proc/self/mountinfo").read_text().splitlines() if len(r.split())>5 and r.split()[4]==str(original)]
        need(len(rows)==1 and "ro" in rows[0][5].split(",") and "rw" not in rows[0][5].split(","),"readonly_private_mount_verified")
        # A fresh exec with clean environment, the same native resolution
        # used by owner/env_clear children. No LD_LIBRARY_PATH workaround.
        probe=cmd(sys.executable,"-B","-c","import ctypes; x=ctypes.CDLL('libsqlite3.so.0'); x.sqlite3_sourceid.restype=ctypes.c_char_p; print(x.sqlite3_libversion_number()); print(x.sqlite3_sourceid().decode())").splitlines()
        need(probe==[str(VERSION),SOURCE_ID],"actual_loader_sqlite_version_and_source")
        need(sqlite_path(bins/"rv-enroll")==original and hash_file(original)==expected[0],"native_enroll_resolution_verified")
        print("PASS private SQLite linker/runtime 3.55.0 source-id exact; all native SQL binaries use the same mounted library.",flush=True)
        # In a one-UID namespace the hosted runner's real root-owned /tmp
        # can appear owned by overflow UID 65534. Supervisor release pin
        # requires every intermediate directory under /tmp to be owned
        # by UID 0 or the service UID, with no group/other writes. Do not
        # weaken it; create an owner-owned private /tmp bind for only this
        # synthetic namespace. All persistent runner inputs stay outside.
        for item in (library,script,bins,*[Path(x).resolve(strict=True) for x in sys.argv[4:]]):
            need(not item.is_relative_to("/tmp"),"inputs_outside_private_tmp")
        tmp_mount=Path("/tmp")
        before=tmp_mount.stat()
        print("private_tmp_before",{"owner_root_or_uid":before.st_uid in (0,os.geteuid()),"mode":oct(stat.S_IMODE(before.st_mode))},flush=True)
        private_tmp=library.parent/"private-runtime-tmp"
        private_tmp.mkdir(mode=0o700)
        mt=private_tmp.stat()
        need(mt.st_uid==os.geteuid() and stat.S_IMODE(mt.st_mode)==0o700,"private_tmp_source")
        cmd("mount","--bind",private_tmp,tmp_mount)
        try:
            after=tmp_mount.stat()
            need((after.st_dev,after.st_ino)==(mt.st_dev,mt.st_ino) and after.st_uid==os.geteuid() and stat.S_IMODE(after.st_mode)==0o700,"private_tmp_owner_mode")
            paths=[r.split() for r in Path("/proc/self/mountinfo").read_text().splitlines() if len(r.split())>5 and r.split()[4]=="/tmp"]
            need(paths and "rw" in paths[-1][5].split(",") and "ro" not in paths[-1][5].split(","),"private_tmp_mount_rw")
            print("private_tmp_after",{"owner_current_uid":True,"mode":"0o700"},flush=True)
            args=sys.argv[3:]
            sys.argv=[str(script),*args]
            sys.path.insert(0,str(script.parent))
            runpy.run_path(str(script),run_name="__main__")
        finally:
            # Namespace only; PID 1 exits immediately after fixture run.
            cmd("umount","-l",tmp_mount)
            # If fixture cleanup succeeded this private source is empty.
            # Never recursively remove a failed fixture or host directory.
            try:private_tmp.rmdir()
            except OSError:pass
    finally:
        # The fixture's Python sqlite3 module may still have the library
        # mapped; ordinary umount can legitimately report EBUSY. Detach
        # this one mount inside the verified private namespace. PID 1
        # then exits and the kernel releases all namespace references.
        cmd("umount","-l",original)
if __name__=="__main__":
    try:run()
    except Exception as exc:
        label=str(exc) if isinstance(exc,AssertionError) and re.fullmatch(r"[A-Za-z0-9_-]+",str(exc)) else "withheld"
        print("FAIL sqlite private preflight",type(exc).__name__,label,flush=True)
        sys.exit(1)
