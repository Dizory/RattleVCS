"""Small opt-in Forge side of Runner .26; no SQLite migration or .25 edits.

Mounts additive /repos/<slug>/api/v1/wake/v2 endpoints only. Otherwise the
existing assembly is untouched. Configure a random per-instance ID out of band;
do not infer it from an address, slug or numeric job ID.
"""
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

import forge_auth as auth
import forge_agent_identity as identity
import forge_events as events
import forge_wake_routes as base


ROUTE=re.compile(r"/repos/([a-z0-9][a-z0-9-]{0,62})/api/v1/wake/v2/(claim|status|finish)",re.ASCII)
_INST=re.compile(r"[0-9a-f]{32}",re.ASCII)
_BEARER=re.compile(r"Bearer rva_api_[A-Za-z0-9_-]{43}",re.ASCII)
INSTANCE_HEADER="X-Rattle-Wake-Instance"


def attach(server, *, instance_id):
    """Call once at explicit startup, before the server starts accepting requests."""
    if (getattr(server,"wake_enabled",False) is not True or type(instance_id) is not str
            or _INST.fullmatch(instance_id) is None or instance_id=="0"*32
            or getattr(server,"wake_instance_id",None) is not None):
        raise ValueError("explicit Forge wake instance metadata is required")
    old=server.RequestHandlerClass

    class WakeV2(old):
        def action(self):
            match=ROUTE.fullmatch(self.path)
            return serve(self,match) if match is not None else super().action()

    server.wake_instance_id=instance_id
    server.RequestHandlerClass=WakeV2


def attach_file(server,path):
    """Load local server-owned instance identity from a private persistent file."""
    file=Path(path)
    if not file.is_absolute() or file.resolve(strict=True)!=file:
        raise ValueError("Forge wake instance file must be absolute and not a symlink")
    fd=os.open(file,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        observed=os.fstat(fd)
        if (not stat.S_ISREG(observed.st_mode) or stat.S_IMODE(observed.st_mode)!=0o600
                or observed.st_uid!=os.geteuid() or observed.st_nlink!=1 or observed.st_size!=33):
            raise ValueError("Forge wake instance file must be owner-only stable state")
        raw=os.read(fd,34)
        if re.fullmatch(rb"[0-9a-f]{32}\n",raw,re.ASCII) is None:
            raise ValueError("invalid Forge wake instance file")
    finally:
        os.close(fd)
    attach(server,instance_id=raw[:-1].decode("ascii"))


def _machine(store,slug,operation,token,data):
    if operation not in ("claim","status","finish"):
        raise events.EventError("invalid wake operation")
    base._fields(base._MACHINE,operation,data)
    with store._connection(snapshot=operation=="status",write=operation!="status") as conn:
        # Require a dedicated, independently issued bearer. All v2 tenant
        # binding, kind/scope checks and job operations share this transaction.
        p=identity.authenticate(conn,token,audience="forge-api",slug=slug,scope="wake.consume")
        if p is None or p.scopes!=frozenset({"wake.consume"}) or p.credential_id!=data["agent_id"]:
            raise auth.ActorDenied("dedicated scoped wake credential required")
        if operation=="status":
            live=events.status(conn,slug=slug,token=token,audience="forge-api",**data)
            row=conn.execute("""SELECT event_id FROM forge_wake_jobs WHERE slug=? AND agent_id=? AND id=?""",
                             (slug,data["agent_id"],data["job_id"])).fetchone()
            if row is None or _INST.fullmatch(row[0]) is None:
                raise events.EventStorageError("wake status event identity unavailable")
            result={"event_id":row[0],**live}
        elif operation=="claim":
            claimed=events.claim(conn,slug=slug,token=token,audience="forge-api",**data)
            result={"job":None if claimed is None else {
                "job_id":claimed.job_id,"lease_token":claimed.lease_token,"lease_until":claimed.lease_until,
                "attempt":claimed.attempt,"wake":claimed.wake}}
        else:
            result={"state":events.finish(conn,slug=slug,token=token,audience="forge-api",**data)}
    # A lease is not disclosed until its same-transaction authorization and
    # state transition have been committed.
    return result


def serve(handler,match):
    service=handler.server
    instance=getattr(service,"wake_instance_id","")
    def reply(code,value):
        extra=((INSTANCE_HEADER,instance),) if code==200 else ()
        if code==401:
            extra+=(("WWW-Authenticate","Bearer"),)
        handler.reply(code,json.dumps(value,separators=(",",":"),allow_nan=False).encode("ascii"),
                      "application/json; charset=utf-8",extra=extra)

    if (getattr(service,"wake_enabled",False) is not True or type(instance) is not str
            or _INST.fullmatch(instance) is None or match is None or not auth.good_slug(match[1])):
        return reply(404,{"error":"not found"})
    request=handler.requestline.split()
    if len(request)!=3 or request[1]!=handler.path or match[0]!=handler.path:
        return reply(400,{"error":"invalid request target"})
    if handler.command!="POST":
        return reply(405,{"error":"method not allowed"})
    if sum(len(k)+len(v)+4 for k,v in handler.headers.items())>8192:
        return reply(431,{"error":"headers too large"})
    fields=handler.headers.get_all
    if (fields("Host",[])!=[urlsplit(service.origin).netloc] or
            fields("Origin",[]) not in ([],[service.origin]) or fields(INSTANCE_HEADER,[])!=[instance]):
        return reply(403,{"error":"not permitted"})
    authz=fields("Authorization",[])
    if fields("Cookie",[]) or len(authz)!=1 or _BEARER.fullmatch(authz[0]) is None:
        return reply(401,{"error":"authentication required"})
    if (fields("Transfer-Encoding",[]) or fields("Content-Encoding",[]) or
            fields("Content-Type",[]) not in (["application/json"],["application/json; charset=utf-8"])):
        return reply(415,{"error":"JSON required"})
    lengths=fields("Content-Length",[])
    if len(lengths)!=1 or re.fullmatch(r"[1-9][0-9]{0,8}",lengths[0],re.ASCII) is None:
        return reply(400,{"error":"invalid request"})
    size=int(lengths[0])
    if size>base.MAX_BODY:
        return reply(413,{"error":"request too large"})
    raw=handler.rfile.read(size)
    if len(raw)!=size:
        return reply(400,{"error":"invalid request"})
    slug,operation=match.groups()
    token=authz[0][7:]
    try:
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=base._unique,parse_constant=base._invalid_constant)
        result=_machine(service.store,slug,operation,token,data)
    except auth.ActorDenied:
        return reply(403,{"error":"not permitted"})
    except (events.EventConflict,events.EventLimit):
        return reply(409,{"error":"wake state does not permit the action"})
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return reply(400,{"error":"invalid parameters"})
    except auth.StoreError:
        return reply(503,{"error":"wake service unavailable"})
    return reply(200,result)
