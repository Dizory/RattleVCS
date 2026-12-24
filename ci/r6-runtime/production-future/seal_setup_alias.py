#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""One-shot HOST ROOT operator helper, only synthetic disposable Docker CI.
Seal a pre-observed exact setup alias in an already running private container.
No mount path re-resolution after namespace switch; no unmount, recursion,
fallback, privilege/sysctl change, or mount flag clearing.
"""
import ctypes
import errno
import json
import os
import platform
import re
import select
import stat
import sys
from pathlib import Path

BASE="/srv/rattlevcs/"
PAIRS={BASE+"trust-setup":BASE+"reader-trust",
       BASE+"writer-setup":BASE+"writer-trust",
       BASE+"pr-setup":BASE+"pr-trust"}
# Linux x86_64/aarch64 UAPI. Refuse other arch/unsupported kernel.
SYS_MOUNT_SETATTR=442
AT_EMPTY_PATH=0x1000
CLONE_NEWNS=0x00020000
SAFE_FLAGS={"ro","nosuid","nodev","noexec"}
ATTR_SET=0x1|0x2|0x4|0x8  # RDONLY, NOSUID, NODEV, NOEXEC; no attr_clr
STEP="arguments"
class Refusal(Exception):pass
def need(test):
    if not test:raise Refusal()
def identity(fd):
    m=os.fstat(fd);return (m.st_dev,m.st_ino)
def num(x):
    need(re.fullmatch(r"[1-9][0-9]{0,19}|0",x) is not None)
    val=int(x);need(val<2**64);return val
def limited(path,cap,dir_fd=None):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC,dir_fd=dir_fd)
    try:
        with os.fdopen(fd,"rb") as f:
            data=f.read(cap+1)
        fd=None
        need(len(data)<=cap)
        return data.decode("ascii")
    finally:
        if fd is not None:
            try:os.close(fd)
            except OSError:pass
def fd_mid(fd):
    text=limited("/proc/self/fdinfo/"+str(fd),4096)
    rows=[line[len("mnt_id:"):].strip() for line in text.splitlines() if line.startswith("mnt_id:")]
    need(len(rows)==1);n=num(rows[0]);need(n>0);return n
def exact_pair(proc,target,mid):
    pair=PAIRS[target]
    rows=[x.split() for x in limited("mountinfo",1048576,proc).splitlines()]
    need(all(len(x)>=10 for x in rows))
    matches=[x for x in rows if x[4]==target]; peers=[x for x in rows if x[4]==pair]
    need(len(matches)==len(peers)==1)
    a,b=matches[0],peers[0]
    need(num(a[0])==mid and a[0]!=b[0] and a[2:4]==b[2:4])
    need(not any(x[4].startswith(target+"/") or x[4].startswith(pair+"/") for x in rows))
    # Never mutate a shared-propagation mount; Docker operator alias must be private.
    need(not any(x.startswith("shared:") for x in a[6:a.index("-")]))
    bflags=set(b[5].split(","));need("ro" in bflags and "rw" not in bflags)
    return set(a[5].split(","))
def process_alive(pidfd):
    poll=select.poll();poll.register(pidfd,select.POLLIN|select.POLLHUP|select.POLLERR)
    need(not poll.poll(0))
def child_dir(root,path):
    fd=os.dup(root)
    try:
        for part in path.strip("/").split("/"):
            nxt=os.open(part,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=nxt
        return fd
    except BaseException:
        os.close(fd);raise
class MountAttr(ctypes.Structure):
    _fields_=[("attr_set",ctypes.c_uint64),("attr_clr",ctypes.c_uint64),
              ("propagation",ctypes.c_uint64),("userns_fd",ctypes.c_uint64)]
def main():
    global STEP
    need(os.geteuid()==0 and platform.machine() in ("x86_64","aarch64") and len(sys.argv)==8)
    pid=num(sys.argv[1]); target=sys.argv[2];mid=num(sys.argv[3])
    expected=(num(sys.argv[4]),num(sys.argv[5]));ns_expected=(num(sys.argv[6]),num(sys.argv[7]))
    need(pid>1 and target in PAIRS and mid>0 and expected[1]>0 and ns_expected[1]>0)
    STEP="pidfd_open"
    fds=[]
    def keep(fd):fds.append(fd);return fd
    try:
        pidfd=keep(os.pidfd_open(pid));process_alive(pidfd)
        STEP="pin_proc_namespace"
        proc=keep(os.open("/proc/"+str(pid),os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW))
        ns=keep(os.open("ns/mnt",os.O_RDONLY|os.O_CLOEXEC,dir_fd=proc))
        local=keep(os.open("/proc/self/ns/mnt",os.O_RDONLY|os.O_CLOEXEC))
        need(identity(ns)==ns_expected and identity(local)!=ns_expected)
        # Exact target is a native non-root PID1 in another namespace.
        status=limited("status",8192,proc).splitlines()
        values={x.split(":",1)[0]:x.split(":",1)[1].split() for x in status if ":" in x}
        need(values.get("NSpid",[-1])[-1]=="1")
        need(values.get("Uid",[])==["65532"]*4 and values.get("Gid",[])==["65532"]*4)
        need(values.get("NoNewPrivs",[])==["1"] and int(values.get("CapEff",["1"])[0],16)==0)
        STEP="pin_exact_target"
        root=keep(os.open("root",os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=proc))
        targetfd=keep(child_dir(root,target))
        peerfd=keep(child_dir(root,PAIRS[target]))
        for fd in (targetfd,peerfd):
            m=os.fstat(fd);need(stat.S_ISDIR(m.st_mode) and m.st_uid==65532 and m.st_gid==65532 and stat.S_IMODE(m.st_mode)==0o700 and identity(fd)==expected)
        need(fd_mid(targetfd)==mid and fd_mid(peerfd)!=mid)
        before=exact_pair(proc,target,mid);need("rw" in before and "ro" not in before)
        process_alive(pidfd)
        STEP="setns_mount"
        c=ctypes.CDLL(None,use_errno=True)
        c.setns.argtypes=(ctypes.c_int,ctypes.c_int);c.setns.restype=ctypes.c_int
        if c.setns(ns,CLONE_NEWNS)!=0:raise OSError(ctypes.get_errno(),"")
        current=keep(os.open("/proc/self/ns/mnt",os.O_RDONLY|os.O_CLOEXEC))
        need(identity(current)==ns_expected and identity(current)!=identity(local))
        STEP="recheck_pinned_target"
        need(identity(targetfd)==expected and fd_mid(targetfd)==mid)
        need(exact_pair(proc,target,mid)==before)
        process_alive(pidfd)
        STEP="mount_setattr"
        attr=MountAttr(ATTR_SET,0,0,0)
        need(ctypes.sizeof(attr)==32)
        c.syscall.argtypes=(ctypes.c_long,);c.syscall.restype=ctypes.c_long
        result=c.syscall(ctypes.c_long(SYS_MOUNT_SETATTR),ctypes.c_int(targetfd),
                         ctypes.c_char_p(b""),ctypes.c_uint(AT_EMPTY_PATH),
                         ctypes.byref(attr),ctypes.c_size_t(ctypes.sizeof(attr)))
        if result!=0:raise OSError(ctypes.get_errno(),"")
        STEP="verify_sealed"
        need(identity(targetfd)==expected and fd_mid(targetfd)==mid)
        sealed=exact_pair(proc,target,mid)
        need(SAFE_FLAGS.issubset(sealed) and "rw" not in sealed)
        # Per existing flags, none may disappear except replacing rw with ro.
        need((before-{"rw"}).issubset(sealed))
        process_alive(pidfd)
        print(json.dumps({"status":"PASS","step":STEP,"errno":0},sort_keys=True),flush=True)
    finally:
        for fd in reversed(fds):
            try:os.close(fd)
            except OSError:pass
if __name__=="__main__":
    try:main()
    except Exception as e:
        # Never show PID, path, mountinfo, token, argv or raw exception.
        err=e.errno if isinstance(e,OSError) and e.errno is not None else 0
        print(json.dumps({"status":"FAIL","step":STEP,"errno":int(err)},sort_keys=True),flush=True)
        raise SystemExit(1)
