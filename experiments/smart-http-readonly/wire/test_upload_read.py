#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Disposable loopback fixtures only: native Rattle control vs frozen Forge wire."""
from argparse import ArgumentParser
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import shutil
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from threading import Thread

SERVICE = "git-upload-pack"
GET = "/git/sample.git/info/refs?service=git-upload-pack"
POST = "/git/sample.git/git-upload-pack"
A, B = b"a" * 40, b"b" * 40
NAK = b"0008NAK\n"


def pkt(body):
    return f"{len(body)+4:04x}".encode() + body


def packet_rows(raw):
    rows = []
    while raw:
        size = int(raw[:4], 16)
        if not size:
            rows.append("flush")
            raw = raw[4:]
            continue
        line = raw[4:size].strip(b"\n").partition(b" ")[0]
        rows.append(line.decode("ascii"))
        raw = raw[size:]
    return rows


def native(exe, *args, payload=b"", runner=None):
    cmd = ([str(runner)] if runner else []) + [str(exe), *args]
    result = subprocess.run(cmd, input=payload, capture_output=True, timeout=10)
    return result.returncode, result.stdout, result.stderr


def differential(exe, wire, runner=None):
    def check(data, expected, code=0):
        r = native(exe, "plan", A.decode(), payload=data, runner=runner)
        assert r == (code, expected, b""), (r[0], code, data[:4])
    def advert(ver,pin):
        r=native(exe,"advertise",str(ver),pin,runner=runner)
        witness=wire.Snapshot(((b"refs/heads/main",pin),),(b"refs/heads/main",pin)) if pin != "-" else wire.Snapshot((),None)
        want=pkt(b"# service=git-upload-pack\n")+b"0000"+witness.advertisement(ver==1)
        assert r == (0,want,b"")
    for v in (0,1):
        for p in (A.decode(),"-"):
            advert(v,p)
    for bad in ("", A.decode().upper(), "0"*40, "a"*39):
        assert native(exe,"advertise","0",bad,runner=runner)==(2,b"",b"")
    assert native(exe,"advertise","2",A.decode(),runner=runner)==(2,b"",b"")
    assert native(exe,"plan","-",runner=runner)==(2,b"",b"")
    want,hint,stop=pkt(b"want "+A+b"\n"),pkt(b"have "+B+b"\n"),pkt(b"done\n")
    caps=pkt(b"want "+A+b" symref=HEAD:refs/heads/main\n")
    allowed_caps={b"symref=HEAD:refs/heads/main"}
    cases = (
        (want+b"0000", b"R"+NAK),
        (want+b"00000000", b"R"+NAK),
        (caps+b"0000"+stop, b"F"+NAK),
        (want+b"0000"+hint+b"0000", b"R"+NAK),
        (want+b"0000"+hint+stop, b"F"+NAK),
        (want*128+b"0000"+stop, b"F"+NAK),
        (want+b"0000"+hint*4096+stop, b"F"+NAK),
        (pkt(b"want "+A)+b"0000"+pkt(b"done"), b"F"+NAK),
        (caps[:4].upper()+caps[4:]+b"0000"+stop, b"F"+NAK),
    )
    for data, expected in cases:
        tips, final=wire.upload_request(data,allowed_caps)
        assert tips==(A.decode(),) and final==(expected[:1]==b"F")
        check(data,expected)
    for denied in (pkt(b"want "+B)+b"0000"+stop,want+pkt(b"want "+B)+b"0000"):
        check(denied,b"",3)
    refused=(
        b"", b"0000", b"0001", b"0002", b"0003", b"0004", b"0005",
        b"zz01", b"000800", want, want+b"0000"+hint, want+b"0000"+stop+b"0000",
        want*129+b"0000"+stop, want+b"0000"+hint*4097+stop,
        pkt(b"want "+b"0"*40)+b"0000"+stop, pkt(b"want "+A.upper())+b"0000"+stop,
        pkt(b"want "+A+b" side-band-64k")+b"0000"+stop,
        pkt(b"want "+A+b" symref=HEAD:refs/heads/main symref=HEAD:refs/heads/main")+b"0000"+stop,
        want+caps+b"0000"+stop, pkt(b"want "+A+b" \r")+b"0000"+stop,
        want+b"0000"+pkt(b"have "+b"0"*40)+stop,
        want+b"0000"+pkt(b"have "+B+b"\r\n")+stop,
        pkt(b"want "+B)+b"0000"+stop+b"x",
        pkt(b"x"*2049), b"0"*(256*1024+1),
    )
    for data in refused:
        check(data,b"",2)
    return {"advertisements":4,"accepted_plans":len(cases),"denied_wants":2,"refused_requests":len(refused)}


def git_command(cwd,*args):
    home=Path(cwd).absolute()
    env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(HOME=str(home),XDG_CONFIG_HOME=str(home),GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1",GIT_TERMINAL_PROMPT="0",GIT_ALLOW_PROTOCOL="http:file",
               GIT_AUTHOR_NAME="Synthetic Fixture",GIT_AUTHOR_EMAIL="synthetic@example.invalid",
               GIT_COMMITTER_NAME="Synthetic Fixture",GIT_COMMITTER_EMAIL="synthetic@example.invalid",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00+00:00",GIT_COMMITTER_DATE="2026-01-01T00:00:00+00:00",
               LC_ALL="C")
    result=subprocess.run(["git",*args],cwd=cwd,env=env,capture_output=True,timeout=65)
    if result.returncode:
        # Fixture has no credential, but keep error diagnostics bounded.
        raise AssertionError(f"stock Git {args[0]} failed ({result.returncode}): {result.stderr[:260]!r}")
    return result.stdout


def prepare_loose_fixture(author, bare, pin):
    """Stock-created fixture objects, copied offline; exercise no receive endpoint."""
    inventory=author/".git"/"objects"
    assert not any((inventory/"pack").glob("*.pack"))
    for fanout in inventory.iterdir():
        if not re.fullmatch(r"[0-9a-f]{2}",fanout.name):
            continue
        assert fanout.is_dir() and not fanout.is_symlink()
        dest=bare/"objects"/fanout.name
        dest.mkdir(mode=0o700,exist_ok=True)
        for src in fanout.iterdir():
            assert re.fullmatch(r"[0-9a-f]{38}",src.name) and src.is_file() and not src.is_symlink()
            prior=dest/src.name
            if prior.exists():
                assert prior.read_bytes()==src.read_bytes()
            else:
                shutil.copyfile(src,prior)
                prior.chmod(0o600)
    git_command(bare,"update-ref","refs/heads/main",pin)


def inventory(repo):
    """Hash the private test fixture only; prove no read request changes bytes."""
    listing={}
    for file in sorted(repo.rglob("*")):
        assert not file.is_symlink()
        if file.is_file():
            listing[file.relative_to(repo).as_posix()]=sha256(file.read_bytes()).hexdigest()
    return listing


def full_pack(core, repo, pin):
    """Generate an independent fixture-only full PACK using existing Rattle W."""
    ordered=git_command(repo,"rev-list","--objects","--no-object-names",pin).splitlines()
    assert 1 <= len(ordered) <= 2048
    request=bytearray(b"W")+struct.pack("!I",len(ordered))
    for oid in ordered:
        name=oid.decode("ascii")
        kind=git_command(repo,"cat-file","-t",name).strip()
        assert kind in (b"commit",b"tree",b"blob")
        body=git_command(repo,"cat-file",kind.decode("ascii"),name)
        canonical=kind+b" "+str(len(body)).encode()+b"\0"+body
        request.extend(struct.pack("!I",len(canonical))+canonical)
    assert len(request) <= 24 * 1024 * 1024
    result=subprocess.run([str(core)],input=request,capture_output=True,timeout=20)
    assert result.returncode==0 and result.stdout[:13]==b"+PACK\0\0\0\x02"+struct.pack("!I",len(ordered))
    return result.stdout[1:], len(ordered)


@dataclass
class WireEvent:
    method: str
    requested: str
    body: bytes
    response: bytes


class FixtureHost(BaseHTTPRequestHandler):
    """Test-only HTTP bridge; no auth, TLS, repo selection or write endpoint."""
    def log_message(self,*_args):
        pass

    def reply(self,status,description,response):
        self.send_response(status)
        self.send_header("Content-Type",description)
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        if self.path != GET:
            self.reply(404,"text/plain",b"")
            return
        headers=self.headers.get_all("Git-Protocol",[])
        version=1 if headers==["version=1"] else 0
        if self.server.kind=="baseline":
            status, body, mime=self.server.forge._git_response(
                self.server.root,"sample",SERVICE,request=None,version_one=version==1,enable_named_branches=True)
            out=b"".join(body) if isinstance(body,tuple) else body
        else:
            code,out,_=native(self.server.guest,"advertise",str(version),self.server.pin)
            assert code==0
            status,mime=200,"application/x-git-upload-pack-advertisement"
        self.server.events.append(WireEvent("GET",",".join(headers),b"",out))
        self.reply(status,mime,out)

    def do_POST(self):
        if (self.path!=POST or self.headers.get_all("Content-Type",[])!=["application/x-git-upload-pack-request"]):
            self.reply(404,"text/plain",b"")
            return
        info=self.headers.get_all("Content-Length",[])
        assert len(info)==1 and info[0].isascii() and info[0].isdigit() and 0 < int(info[0]) <= 256*1024
        request=self.rfile.read(int(info[0]))
        assert len(request)==int(info[0])
        mime="application/x-git-upload-pack-result"
        if self.server.kind=="baseline":
            status,body,mime=self.server.forge._git_response(
                self.server.root,"sample",SERVICE,request=request,version_one=False,enable_named_branches=True)
            if isinstance(body,tuple):
                try:
                    out=b"".join(body)
                finally:
                    from forge_export import release
                    for item in body:
                        if isinstance(item,memoryview):
                            release(item)
            else:
                out=body
        else:
            code,plan,err=native(self.server.guest,"plan",self.server.pin,payload=request)
            assert code==0 and plan in (b"R"+NAK,b"F"+NAK) and not err
            status=200
            out=plan[1:]+(self.server.pack if plan[:1]==b"F" else b"")
        self.server.events.append(WireEvent("POST","",request,out))
        self.reply(status,mime,out)


@contextmanager
def listening(*, kind, root, forge, guest, pin="-", pack=b""):
    with ThreadingHTTPServer(("127.0.0.1",0),FixtureHost) as srv:
        srv.kind,srv.forge,srv.root,srv.guest,srv.pin,srv.pack=kind,forge,root,guest,pin,pack
        srv.events=[]
        t=Thread(target=srv.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        t.start()
        try:
            yield srv, f"http://127.0.0.1:{srv.server_port}/git/sample.git"
        finally:
            srv.shutdown()
            t.join(5)


def verify_clone(client,tip,body):
    assert git_command(client,"rev-parse","HEAD").strip()==tip.encode()
    assert (client/"note.txt").read_bytes()==body
    git_command(client,"fsck","--strict","--full")


def inspect(events,start,closure):
    rounds=0
    unique=[]
    haves=0
    for event in events[start:]:
        if event.method!="POST":
            continue
        parts=packet_rows(event.body)
        haves+=parts.count("have")
        assert event.response.startswith(NAK)
        if parts[-1]=="done":
            pack=event.response[len(NAK):]
            assert struct.unpack("!4sII",pack[:12])==(b"PACK",2,closure)
            unique.append(dict(request_bytes=len(event.body),pack_bytes=len(pack),pack_objects=closure,
                               wants=parts.count("want"),haves=parts.count("have"),
                               phase="final",native_prefix=event.response[:8].decode()))
        else:
            assert event.response==NAK
            rounds+=1
            unique.append(dict(request_bytes=len(event.body),wants=parts.count("want"),
                               haves=parts.count("have"),phase="round",native_prefix=event.response.decode()))
    assert unique and unique[-1]["phase"]=="final"
    return dict(rounds=rounds,haves=haves,frames=unique)


def run(exe,forge_dir,runner,core):
    sys.path.insert(0,str(forge_dir))
    import forge_git as forge
    import smart_http as wire
    import forge_export
    # QA only: public source has no binaries beside its modules.
    forge.APP=forge_export.APP=core.parent
    direct=differential(exe,wire)
    if runner:
        assert differential(exe,wire,runner=runner)==direct
    with tempfile.TemporaryDirectory(prefix="rv-upload-read-test-") as temporary:
        home=Path(temporary)
        root=home/"forge"
        root.mkdir(mode=0o700)
        bare=forge.create(root,"sample")
        author=home/"author"
        author.mkdir()
        git_command(author,"init","--object-format=sha1","-b","main","-q")
        data=author/"note.txt"
        for i in range(38):
            data.write_bytes(f"Synthetic upload fixture revision {i}\n".encode())
            git_command(author,"add","note.txt")
            git_command(author,"commit","-qm",f"Synthetic revision {i}")
        initial=git_command(author,"rev-parse","HEAD").strip().decode()
        initial_text=data.read_bytes()
        # Only fixture setup writes; neither transport accepts a write request.
        prepare_loose_fixture(author,bare,initial)
        before=inventory(bare)
        pack,n0=full_pack(core,bare,initial)
        with listening(kind="native",root=root,forge=forge,guest=exe,pin=initial,pack=pack) as (new,nu), \
             listening(kind="baseline",root=root,forge=forge,guest=exe) as (old,ou):
            paired=(("native",new,nu),("baseline",old,ou))
            clones={}
            records={}
            for kind,server,url in paired:
                records[kind]={}
                for ver in (0,1,2):
                    dest=home/f"{kind}-v{ver}"
                    first=len(server.events)
                    git_command(home,"-c",f"protocol.version={ver}","clone","-q",url,str(dest))
                    verify_clone(dest,initial,initial_text)
                    advertised=server.events[first]
                    assert advertised.method=="GET"
                    assert (b"version 1\n" in advertised.response)==(ver==1)
                    records[kind][f"clone_v{ver}"]=inspect(server.events,first,n0)
                    records[kind][f"clone_v{ver}"]["client_header"]=advertised.requested
                    clones[kind,ver]=dest
                # Same ref: stock fetch requires only the advertisement.
                first=len(server.events)
                git_command(clones[kind,1],"-c","protocol.version=1","fetch","-q","origin")
                assert [event.method for event in server.events[first:]]==["GET"]
                records[kind]["same_ref_post_count"]=0
            assert [x.response for x in new.events if x.method=="GET"] == [x.response for x in old.events if x.method=="GET"]
            assert inventory(bare)==before
            data.write_bytes(b"Synthetic text update. No binary input.\n")
            git_command(author,"add","note.txt")
            git_command(author,"commit","-qm","Synthetic next revision")
            updated=git_command(author,"rev-parse","HEAD").strip().decode()
            prepare_loose_fixture(author,bare,updated)
            before=inventory(bare)
            new.pack,n1=full_pack(core,bare,updated)
            new.pin=updated
            for kind,server,url in paired:
                here=clones[kind,1]
                first=len(server.events)
                git_command(here,"-c","protocol.version=1","fetch","-q","origin")
                assert git_command(here,"rev-parse","origin/main").strip()==updated.encode()
                git_command(here,"merge","--ff-only","-q","origin/main")
                verify_clone(here,updated,data.read_bytes())
                records[kind]["advance_v1"]=inspect(server.events,first,n1)
                assert records[kind]["advance_v1"]["haves"]>0
            assert [x.body for x in new.events if x.method=="POST"] == [x.body for x in old.events if x.method=="POST"]
            assert [x.response for x in new.events if x.method=="GET"] == [x.response for x in old.events if x.method=="GET"]
            assert n1>n0 and inventory(bare)==before
            raw_example=next(event.body for event in new.events if event.method=="POST").decode("ascii")
            final_line=next(event for event in reversed(new.events) if event.method=="POST")
            evidence={"direct":direct, "qemu_direct":bool(runner), "stock_git":git_command(home,"--version").strip().decode(),
                      "clones_and_fetch":records, "wire_example":raw_example,
                      "advance_want_have_kinds":packet_rows(final_line.body),
                      "guest_sha256":sha256(exe.read_bytes()).hexdigest(),
                      "existing_core_sha256":sha256(core.read_bytes()).hexdigest()}
        # A truly unborn backend also advertises and clones without a POST.
        empty=home/"empty"
        empty.mkdir(mode=0o700)
        forge.create(empty,"sample")
        ads=[]
        for kind in ("native","baseline"):
            with listening(kind=kind,root=empty,forge=forge,guest=exe) as (srv,url):
                dest=home/f"empty-{kind}"
                git_command(home,"-c","protocol.version=1","clone","-q",url,str(dest))
                assert [event.method for event in srv.events]==["GET"]
                assert git_command(dest,"symbolic-ref","HEAD").strip() in (b"refs/heads/main",b"refs/heads/master")
                ads.append(srv.events[0].response)
        assert ads[0]==ads[1]
        evidence["unborn_clone_get_only"]=True
        # No packed input or repack dependency for this synthetic ordinary bare layout.
        assert not any((bare/"objects"/"pack").glob("*.pack"))
        evidence["bare_input_loose_only"]=True
        evidence["read_path_unchanged_inventory"]=True
        return evidence


if __name__ == "__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("--guest",type=Path,required=True)
    p.add_argument("--forge",type=Path,required=True)
    p.add_argument("--core",type=Path,required=True)
    p.add_argument("--qemu",type=Path)
    p.add_argument("--json",type=Path)
    o=p.parse_args()
    result=run(o.guest.resolve(strict=True),o.forge.resolve(strict=True),o.qemu.resolve(strict=True) if o.qemu else None,o.core.resolve(strict=True))
    encoded=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if o.json:
        o.json.write_text(encoded)
    else:
        print(encoded,end="")
