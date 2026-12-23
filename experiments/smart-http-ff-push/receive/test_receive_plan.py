#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native receive-plan test. The synthetic listener refuses every attempted write."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from threading import Thread

REF = b"refs/heads/main"
A, B, C = (b"a"*40, b"b"*40, b"c"*40)
ZERO = b"0"*40
CAPS = b" report-status object-format=sha1"
MAX_PACK = 16 * 1024 * 1024 + 20
MAX_REQUEST = MAX_PACK + 4096
GET = "/git/synthetic.git/info/refs?service=git-receive-pack"
POST = "/git/synthetic.git/git-receive-pack"
REJECT_STAGED = b"git write is not enabled in this plan fixture"
BAD_FF = b"non-fast-forward rejected; no data written"
SERVICE = b"# service=git-receive-pack\n"


def pkt(value):
    return f"{len(value)+4:04x}".encode()+value


def plan_bytes(flags,old,new,offset,size,count):
    return b"RVP1"+bytes([flags])+old+new+struct.pack("!III",offset,size,count)


def request(old=A,new=B,ref=REF,caps=CAPS,pack=None):
    body=pkt(old+b" "+new+b" "+ref+b"\0"+caps+b"\n")+b"0000"
    if pack is None:
        # Framing specimen, NOT a valid Git pack. Actual PACK validation is a
        # separate native verifier tested only on genuine stock Git bytes below.
        pack=b"PACK"+struct.pack("!II",2,1)+b"x"*21
    return body+pack


def invoke(exe,*args,body=b"",runner=None,timeout=20):
    command=([str(runner)] if runner else [])+[str(exe),*args]
    r=subprocess.run(command,input=body,capture_output=True,timeout=timeout)
    return (r.returncode,r.stdout,r.stderr)


def direct(guest,baseline,runner=None):
    def run(verb,pin,input=b""):
        return invoke(guest,verb,pin.decode(),body=input,runner=runner)
    for pin in (A,b"-"):
        ref=REF if pin==A else b"capabilities^{}"
        oid=A if pin==A else ZERO
        expected=(pkt(SERVICE)+b"0000"
                  +pkt(oid+b" "+ref+b"\0report-status no-thin object-format=sha1\n")+b"0000")
        assert run("advertise",pin)==(0,expected,b"")
    assert run("advertise",ZERO)==(2,b"",b"")
    assert run("advertise",A.upper())==(2,b"",b"")
    exact=(
        (request(),3,1),
        (request(caps=b"report-status"),1,1),
        (request(caps=b"object-format=sha1 report-status"),3,1),
        (request(caps=b" report-status object-format=sha1",pack=b"PACK"+struct.pack("!II",2,2048)+b"x"*2068),3,2048),
    )
    for wire,flags,count in exact:
        old,new,ref,pack=baseline.split_request(wire)
        assert run("plan",A, wire)==(0,plan_bytes(flags,old,new,len(wire)-len(pack),len(pack),count),b"")
        assert ref==REF
    full=request()
    probes=[
        (A,request(old=C),3), (b"-",request(),3),
        (A,request(ref=b"refs/heads/other"),4), (A,request(ref=b"refs/tags/v1"),4),
        (A,request(new=ZERO),4), (A,request(new=A),4), (b"-",request(old=ZERO),4),
        (A,b"",2), (A,b"0000"+full,2), (A,b"0001"+full,2), (A,b"xxxx"+full,2),
        (A,full[:65],2), (A,full[:int(full[:4],16)]+full,2),
        (A,request(caps=b"report-status report-status"),2),
        (A,request(caps=b"report-status object-format=sha256"),2),
        (A,request(caps=b"report-status side-band-64k"),2),
        (A,request(caps=b"report-status agent=git/fixture"),2),
        (A,request(caps=b"report-status quiet"),2),
        (A,request(caps=b"report-status\0"),2),
        (A,request(caps=b"report-status  object-format=sha1"),2),
        (A,request(caps=b"object-format=sha1"),2),
        (A,request(old=A.upper()),2),
        (A,request(pack=b""),2),
        (A,request(pack=b"PACK"+struct.pack("!II",3,1)+b"x"*25),2),
        (A,request(pack=b"PACK"+struct.pack("!II",2,0)+b"x"*25),2),
        (A,request(pack=b"PACK"+struct.pack("!II",2,2049)+b"x"*25),2),
        (A,request(pack=b"PACK"+struct.pack("!II",2,1)+b"x"*20),2),
        (A,request(pack=b"PACK"+struct.pack("!II",2,1)+b"x"*(MAX_PACK-11)),2),
        (ZERO,full,2),
    ]
    for pin,data,result in probes:
        got=run("plan",pin,data)
        assert got==(result,b"",b""),(result,got[0],len(data))
    return dict(advertisements=2,valid_plans=len(exact),reject_cases=len(probes),
                syntactic_only_specimens=True,advertisement_invalid_pins=2)


def git(cwd,*args,success=True):
    env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",GIT_TERMINAL_PROMPT="0",GIT_ALLOW_PROTOCOL="http:file",
               HOME=str(cwd),XDG_CONFIG_HOME=str(cwd),LC_ALL="C",
               GIT_AUTHOR_NAME="Synthetic fixture",GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Synthetic fixture",GIT_COMMITTER_EMAIL="fixture@example.invalid",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00+00:00",GIT_COMMITTER_DATE="2026-01-01T00:00:00+00:00")
    r=subprocess.run(["git",*args],cwd=cwd,env=env,capture_output=True,timeout=60)
    assert (r.returncode==0)==success,(args[0],r.returncode,r.stderr[:240])
    return r


def known_graph(core,fixture,old,new):
    """Stock Git is the trusted object-graph oracle only for this test fixture."""
    rows=git(fixture,"rev-list","--topo-order","--reverse","--parents",old.decode(),new.decode()).stdout.splitlines()
    indexes={}
    encoded=bytearray()
    assert 0 < len(rows) < 10_000
    for row in rows:
        subject,*parents=row.split()
        assert subject not in indexes and len(parents)<=16
        for parent in parents:
            assert parent in indexes
        if parents:
            assert len(parents)==len(set(parents))
        prev=sorted(indexes[p] for p in parents)
        encoded.append(len(prev))
        for i in prev:
            encoded.extend(struct.pack("!H",i))
        indexes[subject]=len(indexes)
    message=b"G"+struct.pack("!HH",indexes[old],indexes[new])+encoded
    code,out,err=invoke(core,body=message)
    assert code==0 and out in (b"+\x00",b"+\x01",b"+\x02") and not err
    return out[1]


def known_stock_pack(indexpack,pack,count,new):
    code,data,err=invoke(indexpack,body=pack)
    assert code==0 and data[:9]==b"+\xfftOc\0\0\0\x02" and not err
    assert int.from_bytes(data[1029:1033],"big")==count
    assert bytes.fromhex(new.decode()) in {data[i:i+20] for i in range(1033,1033+20*count,20)}
    return len(data)-1


def snapshot(bare):
    result={}
    for p in sorted(bare.rglob("*")):
        assert not p.is_symlink()
        if p.is_file():
            result[p.relative_to(bare).as_posix()]=sha256(p.read_bytes()).hexdigest()
    return result


class Fixture(BaseHTTPRequestHandler):
    """No authentication, writable route, or status-OK response."""
    def log_message(self,*_unused):
        pass

    def reply(self,status,mime,data):
        self.send_response(status)
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path!=GET:
            return self.reply(404,"text/plain",b"unavailable\n")
        result,out,err=invoke(self.server.guest,"advertise",self.server.pin.decode())
        assert result==0 and not err
        self.server.events.append({"method":"GET","response":out})
        self.reply(200,"application/x-git-receive-pack-advertisement",out)

    def do_POST(self):
        if self.path!=POST or self.headers.get_all("Content-Type",[])!=["application/x-git-receive-pack-request"]:
            return self.reply(404,"text/plain",b"unavailable\n")
        fields=self.headers.get_all("Content-Length",[])
        assert len(fields)==1 and fields[0].isascii() and fields[0].isdigit() and 0<int(fields[0])<=MAX_REQUEST
        request_bytes=self.rfile.read(int(fields[0]))
        assert len(request_bytes)==int(fields[0])
        code,planned,err=invoke(self.server.guest,"plan",self.server.pin.decode(),body=request_bytes)
        assert not err and code in (0,2,3,4)
        entry={"method":"POST","body":request_bytes,"exit":code,"plan":planned}
        if code==0:
            assert len(planned)==97 and planned[:4]==b"RVP1" and planned[5:45]==self.server.pin
            offset,size,count=struct.unpack("!III",planned[85:])
            assert request_bytes[offset:offset+4]==b"PACK" and offset+size==len(request_bytes)
            old,new,ref,pack=self.server.baseline.split_request(request_bytes)
            assert (old,new,ref,pack)==(planned[5:45],planned[45:85],REF,request_bytes[offset:])
            entry["ancestry"]=known_graph(self.server.core,self.server.source,old,new)
            # Existing native parser/decoder, on genuine small stock Git PACK.
            # It does not stage into the fixture repo; no repository is opened.
            entry["index_size"]=known_stock_pack(self.server.indexpack,pack,count,new)
            message=REJECT_STAGED if entry["ancestry"]==2 else BAD_FF
            response=pkt(b"unpack not committed\n")+pkt(b"ng "+REF+b" "+message+b"\n")+b"0000"
        else:
            assert not planned
            response=pkt(b"ERR outside the preview wire policy\n")
        assert b"RVP1" not in response
        audit=response
        while audit:
            width=int(audit[:4],16)
            if width==0:
                assert audit==b"0000"
                break
            assert 4 < width <= len(audit)
            msg=audit[4:width].rstrip(b"\n")
            assert msg != b"unpack ok" and not msg.startswith(b"ok ")
            audit=audit[width:]
        entry["response"]=response
        self.server.events.append(entry)
        self.reply(200,"application/x-git-receive-pack-result",response)


@contextmanager
def fixture_host(guest,base,source,pin):
    with ThreadingHTTPServer(("127.0.0.1",0),Fixture) as service:
        service.guest,service.source,service.pin=guest,source,pin
        service.core,service.indexpack=base/"rv-core",base/"rv-indexpack"
        import receive_pack
        service.baseline=receive_pack
        service.events=[]
        worker=Thread(target=service.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        worker.start()
        try:yield service, f"http://127.0.0.1:{service.server_port}/git/synthetic.git"
        finally:
            service.shutdown()
            worker.join(5)


def accept(guest,base,runner,guests):
    sys.path.insert(0,str(base))
    import receive_pack
    from forge_git import create
    cases=direct(guest,receive_pack)
    if runner:
        assert direct(guest,receive_pack,runner)==cases
    with tempfile.TemporaryDirectory(prefix="rv-receive-plan-") as tmp:
        work=Path(tmp)
        root=work/"forge"
        root.mkdir(mode=0o700)
        bare=create(root,"synthetic")
        source=work/"source"
        source.mkdir()
        git(source,"init","--object-format=sha1","-b","main","-q")
        data=source/"note.txt"

        def change(text):
            data.write_text(text+"\n")
            git(source,"add","note.txt")
            git(source,"commit","-qm",text)
            return git(source,"rev-parse","HEAD").stdout.strip()

        common=change("Synthetic common")
        old=change("Synthetic pinned")
        # Before the HTTP listener, stock Git seeds just its disposable local
        # fixture. None of the HTTP requests below has a mutation path.
        git(source,"push","-q",str(bare),"HEAD:refs/heads/main")
        pinned=git(bare,"rev-parse","refs/heads/main").stdout.strip()
        assert pinned==old
        git(bare,"fsck","--strict","--full")
        git(source,"switch","-qc","linear")
        new=change("Synthetic fast forward")
        git(source,"switch","-qc","sibling",common.decode())
        other=change("Synthetic divergence")
        git(source,"tag","test-tag",new.decode())
        git(source,"fsck","--strict","--full")
        assert known_graph(guests/"rv-core",source,old,common)==1  # backward
        assert known_graph(guests/"rv-core",source,old,old)==1     # equal, not FF
        frozen=snapshot(bare)
        with fixture_host(guest,guests,source,pinned) as (srv,url):
            records={}
            def send(kind,args,expected,status,event_expected):
                before=len(srv.events)
                result=git(source,"push","--porcelain",*args,url,*expected,success=status)
                events=srv.events[before:]
                assert [row["method"] for row in events]==event_expected
                assert snapshot(bare)==frozen
                if event_expected==["GET"]:
                    records[kind]={"only_advertisement":True,"git_exit":result.returncode}
                    return
                row=events[-1]
                observed={"git_exit":result.returncode,"planner_exit":row["exit"],"body_bytes":len(row["body"]),
                          "response":row["response"].decode("ascii")}
                assert result.returncode!=0 and b"unpack ok\n" not in row["response"]
                n=int(row["body"][:4],16)
                observed["command_packet_bytes"]=n
                if row["plan"]:
                    assert row["exit"]==0
                    offset,size,count=struct.unpack("!III",row["plan"][85:])
                    observed.update(flags=row["plan"][4],pack_offset=offset,pack_bytes=size,
                                    pack_objects=count,independent_native_index_bytes=row["index_size"],
                                    graph_status=row["ancestry"],command_frame=row["body"][:offset].decode("ascii"))
                records[kind]=observed

            send("fast_forward_valid_plan_still_no_write",[],["refs/heads/linear:refs/heads/main"],False,["GET","POST"])
            assert records["fast_forward_valid_plan_still_no_write"]["graph_status"]==2
            send("ordinary_divergence_client_refuses",[],["refs/heads/sibling:refs/heads/main"],False,["GET"])
            send("forced_non_ff_wire_has_no_force_bit",["--force"],["refs/heads/sibling:refs/heads/main"],False,["GET","POST"])
            assert records["forced_non_ff_wire_has_no_force_bit"]["planner_exit"]==0
            assert records["forced_non_ff_wire_has_no_force_bit"]["graph_status"]==0
            assert b"force" not in records["forced_non_ff_wire_has_no_force_bit"]["command_frame"].encode()
            send("other_ref",[],["refs/heads/linear:refs/heads/other"],False,["GET","POST"])
            assert records["other_ref"]["planner_exit"]==4
            send("tag",[],["refs/tags/test-tag:refs/tags/test-tag"],False,["GET","POST"])
            assert records["tag"]["planner_exit"]==4
            send("delete_not_advertised",[],[":refs/heads/main"],False,["GET"])
            send("multiple",[],["refs/heads/linear:refs/heads/main","refs/heads/linear:refs/heads/other"],False,["GET","POST"])
            assert records["multiple"]["planner_exit"]==2
            send("up_to_date_no_write",[],["refs/heads/main:refs/heads/main"],True,["GET"])
        assert git(bare,"rev-parse","refs/heads/main").stdout.strip()==old
        git(bare,"fsck","--strict","--full")
        assert snapshot(bare)==frozen
        return dict(direct=cases,qemu_direct=bool(runner),stock_git=git(work,"--version").stdout.decode().strip(),
                    baseline_unchanged=True,actual_http_success_reports=0,stock_pushes=records,
                    guest_sha256=sha256(guest.read_bytes()).hexdigest(),
                    rv_core_sha256=sha256((guests/"rv-core").read_bytes()).hexdigest(),
                    rv_indexpack_sha256=sha256((guests/"rv-indexpack").read_bytes()).hexdigest())


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("--guest",type=Path,required=True)
    p.add_argument("--forge",type=Path,required=True)
    p.add_argument("--guests",type=Path,required=True)
    p.add_argument("--qemu",type=Path)
    p.add_argument("--json",type=Path)
    a=p.parse_args()
    result=accept(a.guest.resolve(strict=True),a.forge.resolve(strict=True),a.qemu.resolve(strict=True) if a.qemu else None,a.guests.resolve(strict=True))
    data=json.dumps(result,indent=2,sort_keys=True)+"\n"
    if a.json:a.json.write_text(data)
    else:print(data,end="")
