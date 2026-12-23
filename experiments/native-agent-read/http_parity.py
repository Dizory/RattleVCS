# SPDX-License-Identifier: MIT
"""Synthetic native HTTP↔exact Forge 0.29 branch/tree parity, no network outside loopback."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import contextlib
import http.client
import json
import os
import secrets
import selectors
import shutil
import subprocess
import sys
import tempfile

from qa_reference import copy_baseline,current_server,exchange

ENV={**os.environ,"GIT_AUTHOR_NAME":"Synthetic","GIT_AUTHOR_EMAIL":"fixture@example.invalid",
     "GIT_COMMITTER_NAME":"Synthetic","GIT_COMMITTER_EMAIL":"fixture@example.invalid",
     "GIT_AUTHOR_DATE":"2026-01-01T00:00:00Z","GIT_COMMITTER_DATE":"2026-01-01T00:00:00Z",
     "GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1","GIT_NO_REPLACE_OBJECTS":"1"}

def git(cwd,*args):
    return subprocess.run(["git","-C",str(cwd),*args],env=ENV,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True).stdout.decode().strip()

def raw_exchange(port,path,token,*,data=None,tls=None,method="POST"):
    cls=http.client.HTTPSConnection if tls else http.client.HTTPConnection
    args={"context":tls} if tls else {}
    h={"Authorization":"Bearer "+token,"Content-Type":"application/json"}
    with contextlib.closing(cls("127.0.0.1",port,timeout=8,**args)) as c:
        c.request(method,path,body=data,headers=h)
        with c.getresponse() as r:
            return r.status,dict(r.getheaders()),r.read(1024*1024+1)

def forge_args():
    p=ArgumentParser(description=__doc__)
    p.add_argument("public_source",type=Path);p.add_argument("--guests",type=Path,required=True);p.add_argument("rattle_bin",type=Path);p.add_argument("--emulator",type=Path)
    return p.parse_args()

def main():
    args=forge_args()
    with tempfile.TemporaryDirectory(prefix="rv-repo-views-") as tmp:
        scratch=Path(tmp);app=scratch/"forgesrc";app.mkdir(mode=0o700)
        copy_baseline(args.public_source,args.guests,app)
        sys.path.insert(0,str(app))
        import forge_catalogue
        import forge_agent_identity as agents
        with current_server(app) as (reference,volume,_,tls):
            st=reference.store;pwd=secrets.token_urlsafe(28);st.bootstrap("owner",pwd)
            session=st.login("owner",pwd)
            slug="fixture";prefix="/repos/fixture/api/v1"
            info=prefix;branches=prefix+"/repo_branches";browse=prefix+"/repo_browse"
            for name in (slug,"neighbor"):forge_catalogue.create(volume,st,name)
            def issue(name,audience,scopes):
                with st._connection(write=True) as db:
                    record=agents.issue(db,slug=name,actor=session,audience=audience,scopes=scopes,label="Synthetic repo view")
                return record.principal.credential_id,record.take_token()
            cid,token=issue(slug,"forge-api",["repo.read"])
            _,other=issue("neighbor","forge-api",["repo.read"])
            _,wrong=issue(slug,"forge-api",["issue.read"])
            _,mcp=issue(slug,"forge-mcp",["repo.read"])
            wd=next(volume.rglob("auth.sqlite3")).parent
            actual=volume/"repos"/(slug+".git")
            mirrored=wd/"repo.git"
            shutil.copytree(actual,mirrored)
            (wd/".rv-machine-meta-lab").write_text("Rattle service metadata isolated fixture v1\n")
            enrollment="Rattle repository views isolated fixture v1\n"+slug+"\n"
            (wd/".rv-agent-repo-views").write_text(enrollment)
            (mirrored/".rv-agent-repo-binding").write_text(enrollment)
            cmd=[str(args.rattle_bin.resolve(strict=True)),"--serve-fixture",slug,"116"]
            if args.emulator:cmd.insert(0,str(args.emulator.resolve(strict=True)))
            wrong_start=subprocess.run([*cmd[:-2],"neighbor","1"],cwd=wd,capture_output=True,timeout=6)
            assert wrong_start.returncode==3 and not wrong_start.stdout
            (mirrored/".rv-agent-repo-binding").write_text(enrollment.replace("fixture\n","neighbor\n"))
            bad_binding=subprocess.run(cmd,cwd=wd,capture_output=True,timeout=6)
            assert bad_binding.returncode==3 and not bad_binding.stdout
            (mirrored/".rv-agent-repo-binding").write_text(enrollment)
            proc=subprocess.Popen(cmd,cwd=wd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout,selectors.EVENT_READ);assert selector.select(10),"missing listener"
                ready=proc.stdout.readline().strip();assert ready.startswith("LISTEN 127.0.0.1:"),ready
                port=int(ready.rsplit(":",1)[1]);count=0
                def both(path,t,code,*,method="GET",body=None,origin=False,raw=None):
                    nonlocal count
                    if raw is not None:
                        a=raw_exchange(reference.server_port,path,t,data=raw,tls=tls,method=method)
                        b=raw_exchange(port,path,t,data=raw,method=method)
                    else:
                        h={"Authorization":"Bearer "+t} if t else {}
                        if origin:h["Origin"]="https://untrusted.invalid"
                        a=exchange(reference.server_port,path,headers=h,method=method,body=body,tls=tls)
                        b=exchange(port,path,headers=h,method=method,body=body)
                    assert a[0]==b[0]==code, (path,a[0],b[0],code)
                    assert json.loads(a[2])==json.loads(b[2]),(path,a[0],json.loads(a[2]),json.loads(b[2]))
                    assert a[1].get("WWW-Authenticate")==b[1].get("WWW-Authenticate")
                    assert b[1].get("Cache-Control")=="no-store"
                    count+=1
                    return json.loads(b[2])
                assert both(info,token,200)["slug"]==slug
                assert both(branches,token,200)=={"branches":{},"default":"main"}
                assert both(browse,token,200,body={})=={"path":"","entries":[],"entries_omitted":False,"tip":None}
                assert both(browse,token,200,body={"section":"history"})=={"tip":None,"commits":[],"bounded_first_parent":True}
                both(browse,token,400,body={"branch":"feature/absent"})
                both(browse,token,400,body={"path":"missing"})
                for t,code in ((None,401),(other,401),(wrong,403),(mcp,401),("rvp_"+"X"*43,401),("rva_api_"+"Z"*43,401)):
                    both(branches,t,code)
                    both(browse,t,code,body={})
                both(branches,token,403,origin=True)
                both(browse,token,405)
                both(branches,token,200,method="POST",body={})
                both(branches,token,400,body={"extra":""})

                work=scratch/"work";work.mkdir(mode=0o700);git(work,"init","-q","--initial-branch=main")
                folder=work/"资料";folder.mkdir()
                (folder/"alpha & bravo.txt").write_text("Synthetic fixture\n")
                (folder/"second.txt").write_text("Another literal row\n")
                (work/"normal.txt").write_text("First\n")
                for filename,body in [("empty",b""),("unicode.md",'Привет 👋 | "x"\n'.encode()),("bin",b"a\0b"),("invalid",b"\xff"),("max",b"x"*131072),("too-big",b"x"*131073)]:
                    (work/filename).write_bytes(body)
                with open(os.fsencode(work)+b"/unencoded-\xff","wb") as f:f.write(b"non-UTF8 label")
                git(work,"add","-A");git(work,"commit","-m","Тест\tαβ 👩‍💻 первый")
                old=git(work,"rev-parse","HEAD")
                (work/"next.txt").write_text("Second\n")
                git(work,"add","-A");git(work,"commit","-m","a"*255+"Ж работает")
                new=git(work,"rev-parse","HEAD")
                for repo in (actual,mirrored):
                    shutil.copytree(work/".git"/"objects",repo/"objects",dirs_exist_ok=True)
                    git(repo,"update-ref","refs/heads/main",old)
                    git(repo,"update-ref","refs/heads/archive",old)
                    git(repo,"pack-refs","--all")
                    assert not (repo/"refs/heads/main").exists()
                    git(repo,"update-ref","refs/heads/main",new) # loose shadows packed
                    git(repo,"update-ref","refs/heads/feature/inspect",old)
                    git(repo,"fsck","--strict","--full","--no-dangling")
                assert both(branches,token,200)=={"branches":{"archive":old,"feature/inspect":old,"main":new},"default":"main"}
                hist=both(browse,token,200,body={"section":"history","expected_tip":new});assert len(hist["commits"])==2 and hist["bounded_first_parent"]
                both(browse,token,200,body={"section":"history","branch":"archive"})
                both(browse,token,400,body={"section":"history","path":"normal.txt"})
                both(browse,token,400,body={"section":"history","expected_tip":old})
                # Independent side lineage, merge with two parents; older reachable commits
                # outside first-parent prefix must never spill past the reference limit.
                git(work,"switch","-q","-c","topic-for-merge",old)
                (work/"side.txt").write_text("side-only\n");git(work,"add","side.txt");git(work,"commit","-m","side topic")
                side=git(work,"rev-parse","HEAD")
                git(work,"switch","-q","-c","deep-chain",new)
                for j in range(22):git(work,"commit","--allow-empty","-qm","фикс "+str(j))
                git(work,"merge","--no-ff","-qm","merge summary","topic-for-merge");deep=git(work,"rev-parse","HEAD")
                for repo in (actual,mirrored):
                    shutil.copytree(work/".git"/"objects",repo/"objects",dirs_exist_ok=True,copy_function=lambda src,dst: dst if os.path.exists(dst) else shutil.copy2(src,dst));git(repo,"update-ref","refs/heads/deep",deep)
                deep_hist=both(browse,token,200,body={"section":"history","branch":"deep","expected_tip":deep})
                assert len(deep_hist["commits"])==20 and deep_hist["commits"][0]["subject"]=="merge summary"
                assert all(v["oid"]!=side for v in deep_hist["commits"])
                root=both(browse,token,200,body={"expected_tip":new,"section":"tree"})
                assert root["tip"]==new and root["entries_omitted"] and any(x["name"]=="资料" for x in root["entries"])
                sub=both(browse,token,200,body={"path":"资料","branch":"feature/inspect","expected_tip":old})
                assert sub=={"path":"资料","entries":[{"name":"alpha & bravo.txt","kind":"blob","path":"资料/alpha & bravo.txt"},
                  {"name":"second.txt","kind":"blob","path":"资料/second.txt"}],"entries_omitted":False,"tip":old}
                for fname in ("empty","unicode.md","bin","invalid","max","too-big","资料/alpha & bravo.txt","next.txt"):
                    v=both(browse,token,200,body={"section":"file","path":fname,"expected_tip":new})
                    assert v["tip"]==new and v["path"]==fname
                for args in ({"section":"file","path":""},{"section":"file","path":"资料"},{"section":"file","path":"../x"},{"section":"file","path":"next.txt","expected_tip":old},{"section":"file","path":"next.txt","branch":"archive"}):
                    both(browse,token,400,body=args)
                both(browse,token,400,body={"expected_tip":old})
                both(browse,token,400,body={"path":"normal.txt"})
                both(browse,token,400,body={"path":"资料/missing"})
                both(browse,token,400,body={"path":".."})
                both(browse,token,400,body={"path":"资料//x"})
                both(browse,token,400,body={"expected_tip":"0"*40})
                both(browse,token,400,body={"branch":False})
                both(browse,token,400,body={"unexpected":"something"})
                for data in (b'{"branch":"main","branch":"main"}',b'{"branch":"\xff"}',b'{"path":"\\ud800"}',
                             b'{"x":{"dup":1,"dup":2}}',b'{"branch":}',b'{"path":true,"x":9007199254740992}'):
                    both(browse,token,400,method="POST",raw=data)
                # Advance one live branch and prove the next request isn't a startup snapshot.
                for repo in (actual,mirrored):
                    git(repo,"update-ref","refs/heads/feature/inspect",new,old)
                assert both(branches,token,200)["branches"]["feature/inspect"]==new
                both(browse,token,400,body={"branch":"feature/inspect","expected_tip":old})
                both(browse,token,200,body={"branch":"feature/inspect","expected_tip":new})
                with st._connection(write=True) as db:
                    rotated=agents.rotate(db,actor=session,slug=slug,credential_id=cid)
                fresh=rotated.take_token()
                both(branches,token,401);both(browse,token,401,body={})
                both(branches,fresh,200);both(browse,fresh,200,body={})
                with st._connection(write=True) as db:assert agents.revoke(db,actor=session,slug=slug,credential_id=cid)
                both(branches,fresh,401);both(browse,fresh,401,body={})
                _,again=issue(slug,"forge-api",["repo.read"])
                both(branches,again,200);both(browse,again,200,body={"path":"资料"})
                def in_flight(t,change,wants):
                    command=[*cmd[:-3],"--serve-race-fixture",slug]
                    trial=subprocess.Popen(command,cwd=wd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE,text=True)
                    def line():
                        with selectors.DefaultSelector() as selector:
                            selector.register(trial.stdout,selectors.EVENT_READ)
                            assert selector.select(9),"missing fixture barrier"
                        return trial.stdout.readline().strip()
                    try:
                        listen=line()
                        assert listen.startswith("LISTEN 127.0.0.1:")
                        number=int(listen.rsplit(":",1)[1])
                        body={"branch":"feature/inspect","expected_tip":new}
                        with ThreadPoolExecutor() as pool:
                            request=pool.submit(exchange,number,browse,body=body,headers={"Authorization":"Bearer "+t})
                            assert line()=="VIEW READY"
                            change()
                            trial.stdin.write("G");trial.stdin.flush()
                            result=request.result(timeout=10)
                        assert result[0]==wants
                        expected=exchange(reference.server_port,browse,body=body,
                                          headers={"Authorization":"Bearer "+t},tls=tls)
                        assert expected[0]==result[0] and json.loads(expected[2])==json.loads(result[2])
                        assert "entries" not in json.loads(result[2])
                        assert trial.wait(timeout=5)==0
                    finally:
                        if trial.poll() is None:trial.kill()
                        trial.communicate(timeout=4)
                current_id,in_flight_token=issue(slug,"forge-api",["repo.read"])
                def revoke():
                    with st._connection(write=True) as db:
                        assert agents.revoke(db,actor=session,slug=slug,credential_id=current_id)
                in_flight(in_flight_token,revoke,401)
                def move_ref():
                    for repo in (actual,mirrored):
                        git(repo,"update-ref","refs/heads/feature/inspect",old,new)
                in_flight(again,move_ref,400)
                st.reset_password("owner",secrets.token_urlsafe(30))
                both(branches,again,401);both(browse,again,401,body={})
                print(f"PASS {count+2} actual HTTP status/JSON/auth cases vs exact .29, stock Git branch override, tree reachability, Unicode, rotation/revocation/revision and in-flight revocation/ref change")
            finally:
                if proc.poll() is None:proc.terminate()
                proc.communicate(timeout=5)


if __name__=="__main__":
    main()
