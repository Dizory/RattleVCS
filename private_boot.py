"""Private credentials for an explicit, loopback-only first boot. Never returns data to logs."""
import hmac
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess as sp

DIR=".rv-private-bootstrap-v1"
STAGE=".rv-private-bootstrap-creating"
def public_host(value):
    """The SNI, browser origin and edge hostname are the same bare DNS name."""
    if type(value) is not str or not 1 <= len(value) <= 253:
        raise ValueError("Invalid RV_PUBLIC_HOST: supply a lowercase DNS name without scheme or port")
    labels = value.split(".")
    if ((len(labels) < 2 and value != "localhost")
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", labels[-1])
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in labels)):
        raise ValueError("Invalid RV_PUBLIC_HOST: supply a lowercase DNS name without scheme or port")
    return value


HOST=public_host(os.environ.get("RV_PUBLIC_HOST", "forge.example.invalid"))
MARK=b"RattleVCS private bootstrap v1\n"+HOST.encode()+b"\n"
FILES={"read.token","write.token","server-chain.pem","server.key","pilot-ca.pem","marker"}

def require(b,msg):
    if not b: raise ValueError(msg)

def check_dir(p):
    s=p.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,"Private state or volume requires regular directory owned by application, mode 0700")

def read(p,limit=32768):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        m=os.fstat(f.fileno())
        require(stat.S_ISREG(m.st_mode) and stat.S_IMODE(m.st_mode) in (0o400,0o600) and m.st_nlink==1 and m.st_uid==os.geteuid(),"Unsafe private state file; not repaired")
        data=f.read(limit+1)
        require(0<len(data)<=limit,"Private state file empty/oversized")
        return data

def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def validate(path):
    check_dir(path)
    require({p.name for p in path.iterdir()}==FILES,"Private state incomplete or contains unexpected files; not regenerating")
    values={n:read(path/n,32768 if n.endswith((".key",".pem")) else 160) for n in FILES}
    require(values["marker"]==MARK and all(re.fullmatch(rb"[A-Za-z0-9_-]{48}\n",values[n]) for n in ("read.token","write.token")),"Invalid private state marker or credentials")
    require(not hmac.compare_digest(values["read.token"],values["write.token"]),"Private state credentials not independent")
    require(values["server-chain.pem"]==values["pilot-ca.pem"] and values["pilot-ca.pem"].startswith(b"-----BEGIN CERTIFICATE-----"),"Private identity files disagree")
    return values

def write(p,data):
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def openssl(*args):
    sp.run(["openssl",*args],check=True,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=30,
           env={"PATH":"/usr/local/bin:/usr/bin:/bin"})

def issue_internal_tls(stage):
    """Issue a self-signed leaf inside the caller's new private directory."""
    check_dir(stage)
    require(not any(os.path.lexists(stage/name) for name in ("server.key","server-chain.pem","pilot-ca.pem")),
            "Refusing to overwrite an internal TLS identity")
    openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-noenc","-days","90",
            "-subj","/CN="+HOST,"-addext","basicConstraints=critical,CA:FALSE","-addext","keyUsage=critical,digitalSignature",
            "-addext","extendedKeyUsage=serverAuth","-addext","subjectAltName=DNS:"+HOST,
            "-keyout",str(stage/"server.key"),"-out",str(stage/"server-chain.pem"))
    for n in ("server.key","server-chain.pem"):
        (stage/n).chmod(0o600)
        fd=os.open(stage/n,os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    write(stage/"pilot-ca.pem",read(stage/"server-chain.pem"))

def setup(root):
    check_dir(root); target=root/DIR; stage=root/STAGE
    require(not os.path.lexists(stage),"Interrupted private initialization; inspect the dedicated volume; no repair attempted")
    if os.path.lexists(target):
        values=validate(target);return target,values
    require(not any(root.iterdir()),"Missing bootstrap state on a nonempty volume; refusing to replace credentials")
    stage.mkdir(mode=0o700)
    sync_dir(root)
    published=False
    try:
        # Recheck after exclusive mkdir, including against a concurrent completed init.
        require({p.name for p in root.iterdir()}=={STAGE},"Volume changed while reserving private state")
        write(stage/"marker",MARK)
        for role in ("read","write"):
            write(stage/(role+".token"),secrets.token_urlsafe(36).encode("ascii")+b"\n")
        issue_internal_tls(stage)
        values=validate(stage);sync_dir(stage)
        require(not os.path.lexists(target),"Private state appeared concurrently")
        os.rename(stage,target);published=True;sync_dir(root)
        return target,values
    finally:
        if not published and stage.exists():shutil.rmtree(stage)
