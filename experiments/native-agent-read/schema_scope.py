# SPDX-License-Identifier: MIT
"""Additional defensive scope and exact schema checks, synthetic fixtures only."""
import argparse
from contextlib import closing
from pathlib import Path
import hashlib
import json
import secrets
import selectors
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from qa_reference import current_server,copy_baseline,exchange

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("public_source",type=Path)
p.add_argument("rattle_bin",type=Path)
p.add_argument("--guests",type=Path,required=True)
p.add_argument("--emulator",type=Path)
a=p.parse_args()

with tempfile.TemporaryDirectory(prefix="rv-agent-read-schema-scratch-") as t:
    root=Path(t)
    app=root/"reference"
    app.mkdir(mode=0o700)
    copy_baseline(a.public_source,a.guests,app)
    sys.path.insert(0,str(app))
    import forge_agent_identity as agents
    import forge_catalogue
    from forge_issues import IssueStore
    with current_server(app) as (ref,volume,_,tls):
        st=ref.store
        password=secrets.token_urlsafe(24)
        st.bootstrap("owner",password)
        owner=st.login("owner",password)
        for name in ("sample","other"):forge_catalogue.create(volume,st,name)
        IssueStore(st).create("sample",actor=owner,title="Safe synthetic topic",body="Local test only")
        def token(slug,scopes,aud="forge-api"):
            with st._connection(write=True) as db:
                return agents.issue(db,slug=slug,actor=owner,audience=aud,scopes=scopes,label="Synthetic check").take_token()
        view=token("sample",["repo.read"])
        issue=token("sample",["issue.read"])
        both=token("sample",["repo.read","issue.read"])
        outside=token("other",["repo.read","issue.read"])
        wrong=token("sample",["repo.read","issue.read"],"forge-mcp")
        dbsrc=next(volume.rglob("auth.sqlite3"))
        wd=root/"lab"
        wd.mkdir(mode=0o700)
        dbfile=wd/"auth.sqlite3"
        shutil.copyfile(dbsrc,dbfile)
        dbfile.chmod(0o600)
        shutil.copytree(volume/"repos"/"sample.git",wd/"repo.git")
        marker="Rattle repository views isolated fixture v1\nsample\n"
        (wd/".rv-machine-meta-lab").write_text("Rattle service metadata isolated fixture v1\n")
        (wd/".rv-agent-repo-views").write_text(marker)
        (wd/"repo.git"/".rv-agent-repo-binding").write_text(marker)
        cmd=[str(a.rattle_bin.resolve(strict=True)), "--serve-fixture","sample","32"]
        if a.emulator:cmd.insert(0,str(a.emulator.resolve(strict=True)))
        proc=subprocess.Popen(cmd,cwd=wd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                assert sel.select(10)
            msg=proc.stdout.readline();assert msg.startswith("LISTEN 127.0.0.1:")
            port=int(msg.strip().rsplit(":",1)[1])
            info="/repos/sample/api/v1"
            detail=info+"/issue_get"
            def got(path,tok,code,body=None,ref_check=True,reply=None):
                h={"Authorization":"Bearer "+tok}
                actual=exchange(port,path,headers=h,body=body)
                assert actual[0]==code and actual[1].get("Cache-Control")=="no-store"
                response=json.loads(actual[2])
                if ref_check:
                    oracle=exchange(ref.server_port,path,headers=h,body=body,tls=tls)
                    assert oracle[0]==actual[0] and json.loads(oracle[2])==response
                if reply is not None: assert response==reply
            original=hashlib.sha256(dbfile.read_bytes()).digest()
            got(info,view,200)
            got(detail,view,403,{"number":1})
            got(info,issue,403)
            got(detail,issue,200,{"number":1})
            got(info,both,200)
            got(detail,both,200,{"number":1})
            got(info,outside,401)
            got(detail,wrong,401,{"number":1})
            # The canonical GET view also permits an empty POST in the .29 API.
            got(info,view,200,{})
            assert hashlib.sha256(dbfile.read_bytes()).digest()==original
            denied={"error":"service unavailable"}
            for command,reset in (
                ("PRAGMA user_version=5","PRAGMA user_version=6"),
                ("PRAGMA application_id=123","PRAGMA application_id=0x52564647"),
                ("CREATE TABLE synthetic_wrong_catalog(id INTEGER)","DROP TABLE synthetic_wrong_catalog"),
            ):
                with closing(sqlite3.connect(dbfile)) as db, db:
                    db.execute(command)
                got(detail,both,503,{"number":1},ref_check=False,reply=denied)
                with closing(sqlite3.connect(dbfile)) as db, db:
                    db.execute(reset)
                got(detail,both,200,{"number":1})
            print("RATTLE_AGENT_SCHEMA_SCOPE_PASS 15 (exact app_id, user_version, catalog, repo/audience/scope, unchanged DB before deliberate schema QA)")
        finally:
            proc.terminate()
            stdout,stderr=proc.communicate(timeout=8)
            assert not stdout and not stderr
