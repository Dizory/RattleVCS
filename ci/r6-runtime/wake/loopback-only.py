#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Enable lo only after checking a fresh private network namespace."""
import fcntl
import os
from pathlib import Path
import socket
import struct
import sys


def main():
    if len(sys.argv)<2 or os.geteuid()==0:
        raise SystemExit("a nonroot private network fixture is required")
    if os.getpid()!=1:
        raise SystemExit("fixture must own PID 1 in a private process namespace")
    # Linux exposes the names/routes of the actual network namespace through
    # procfs. Avoid needing access to the host's sysfs or raw netlink.
    status=Path("/proc/net/dev").read_text("ascii")
    names={line.partition(":")[0].strip() for line in status.splitlines() if ":" in line}
    if names!={"lo"}:
        raise SystemExit("private network contains an external interface")
    for r in Path("/proc/net/route").read_text("ascii").splitlines()[1:]:
        row=r.split()
        if not row or row[0]!="lo" or row[1]=="00000000":
            raise SystemExit("unexpected IPv4 route")
    for r in Path("/proc/net/ipv6_route").read_text("ascii").splitlines():
        row=r.split()
        # A normal new namespace has a loopback-only kernel unreachable
        # pseudo-route; the 0x200 (RTF_REJECT) flag guarantees it isn't usable.
        if not row or row[-1]!="lo" or (row[1]=="00" and not int(row[-2],16)&0x200):
            raise SystemExit("unexpected IPv6 route")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as fd:
        req=struct.pack("16sh22x",b"lo",0)  # struct ifreq, Linux 64-bit
        info=fcntl.ioctl(fd,0x8913,req)  # SIOCGIFFLAGS
        current=struct.unpack("16sh22x",info)[1]
        if not current&0x0001:  # IFF_UP
            fcntl.ioctl(fd,0x8914,struct.pack("16sh22x",b"lo",current|0x0001))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0))
    os.execv(sys.executable,[sys.executable,"-B",*sys.argv[1:]])


if __name__=="__main__":
    main()
