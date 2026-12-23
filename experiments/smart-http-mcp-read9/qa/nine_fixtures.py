# SPDX-License-Identifier: MIT
"""Stock Git, Issue, PR, and Discussions seeds for the disposable QA only."""
from pathlib import Path
import shutil
import subprocess as sp

HIDDEN_TOPIC="HIDDEN_TOPIC_ALPHA_MUST_NOT_LEAK"
HIDDEN_REPLY="HIDDEN_REPLY_ALPHA_MUST_NOT_LEAK"
RACE_REPLY="RACE_REPLY_HIDE_AFTER_READ"
RACE_TOPIC="RACE_TOPIC_HIDE_AFTER_READ"
REF_CAD="feature/cam"


def fixtures(work, volume, reference, store, owner, cert):
    from forge_issues import IssueStore
    from forge_pr import PRStore
    from forge_discussions import DiscussionStore
    from test_large_git014 import Redactor, StockGit
    import forge_compare
    from forge_pull_routes import observe

    qa=work/"stock-corpus";qa.mkdir(mode=0o700)
    cli=StockGit(qa,cert,Redactor())
    git=cli.cmd
    src=qa/"source";src.mkdir(mode=0o700)
    git(src,"init","-q","-b","main","--object-format=sha1")
    (src/"docs").mkdir()
    (src/"docs"/"текст.txt").write_text("known α synthetic preview\nsecond line\n")
    (src/"README.md").write_text("First stock revision\n")
    (src/"binary.bin").write_bytes(b"stock\x00binary\xfffixture")
    (src/"oversize.txt").write_text("A"*(128*1024+1))
    initial=cli.commit(src,"Initial stock tree").decode()
    git(src,"switch","-q","-c",REF_CAD)
    (src/"docs"/"feature.txt").write_bytes(b"Separate nested feature\n")
    first=cli.commit(src,"Nested synthetic branch").decode()
    git(src,"switch","-q","main")
    (src/"README.md").write_text("Second stock revision\n")
    middle=cli.commit(src,"Main synthetic α").decode()
    git(src,"-c","user.name=Synthetic","-c","user.email=synth@localhost","merge",
        "-q","--no-ff",REF_CAD,"-m","Real two-parent synthetic merge")
    current=cli.tip(src).decode()
    parents=git(src,"show","-s","--format=%P",current).stdout.decode().strip().split(" ")
    assert parents==[middle,first]
    (src/"README.md").write_text("After pin must yield a different current tip\n")
    later=cli.commit(src,"Later pinned tip").decode()

    real=volume/"repos"/"alpha.git"
    shutil.copytree(src/".git"/"objects",real/"objects",dirs_exist_ok=True)
    git(real,"update-ref","refs/heads/main",initial)
    git(real,"update-ref","refs/heads/archive",initial)
    git(real,"pack-refs","--all")
    assert not (real/"refs/heads/main").exists()
    git(real,"update-ref","refs/heads/main",current)
    git(real,"update-ref","refs/heads/"+REF_CAD,first)
    git(real,"fsck","--strict","--full","--no-dangling")

    issues=IssueStore(store)
    prs=PRStore(store)
    ds=DiscussionStore(store)
    sets={}
    for slug in ("alpha","beta"):
        for i in range(3):
            n=issues.create(slug,actor=owner,title=f"Fixture α issue {i}",
                            body="Unicode: «Заметка» 💻 & <not-HTML>\n\"verbatim\"")["number"]
            issues.comment(slug,n,"Synthetic reply #1",actor=owner)
            issues.comment(slug,n,"Synthetic reply #2",actor=owner)
            if i==1:issues.close(slug,n,actor=owner)
        for i in range(2):
            n=prs.open(slug,actor=owner,source=REF_CAD,target="main",source_oid=first,
                       target_oid=current,title=f"Fixture PR {i}",body="Portable PR review 💻")["number"]
            prs.comment(slug,n,"Authoritative synthetic PR comment",actor=owner)
            if i==0:prs.close(slug,n,actor=owner)
        qa_section=ds.create_category(slug,actor=owner,name="Вопросы α",kind="qa")["number"]
        discuss_section=ds.create_category(slug,actor=owner,name="Общие",kind="discussion")["number"]
        hidden=ds.create_topic(slug,actor=owner,category_number=qa_section,title="Hidden synthetic topic",
                               body=HIDDEN_TOPIC)["number"]
        ds.reply(slug,hidden,"Another hidden detail",actor=owner)
        ds.hide_topic(slug,hidden,actor=owner,reason="never reveal private rationale")
        visible=ds.create_topic(slug,actor=owner,category_number=qa_section,title="Visible synthetic topic",
                                body="Visible Q&A αβ")["number"]
        h=ds.reply(slug,visible,HIDDEN_REPLY,actor=owner)["number"]
        child=ds.reply(slug,visible,"Visible nested accepted reply",actor=owner,parent_number=h)["number"]
        ds.set_answer(slug,visible,actor=owner,reply_number=child)
        ds.hide_reply(slug,visible,h,actor=owner,reason="never reveal reply reason")
        r=ds.reply(slug,visible,RACE_REPLY,actor=owner)["number"]
        ds.set_locked(slug,visible,actor=owner,locked=True)
        disposable=ds.create_topic(slug,actor=owner,category_number=discuss_section,
                                   title="To hide after read",body=RACE_TOPIC)["number"]
        sets[slug]={"visible":visible,"race_reply":r,"race_topic":disposable,"qa_category":qa_section,
                    "discuss_category":discuss_section,"hidden_topic":hidden}

    # A real .29 FF publishes archive, including its merge receipt.
    pr=prs.open("alpha",actor=owner,source="main",target="archive",source_oid=current,target_oid=initial,
                title="Legitimately published FF from .29",body="Native reads only")["number"]
    def ff(source,target,soid,toid,**hooks):
        return forge_compare.merge_ff(volume,"alpha",source,target,soid,toid,**hooks)
    with reference.transaction("alpha",write=True):
        landed=prs.merge("alpha",pr,actor=owner,publish=ff,observe=observe(volume,"alpha"),expected=(current,initial))
    assert landed["status"]=="merged" and landed["merged_oid"]==current

    auth=volume/"auth";mirror=auth/"repo.git"
    shutil.copytree(real,mirror)
    enrollment="Rattle repository views isolated fixture v1\nalpha\n"
    (auth/".rv-agent-repo-views").write_text(enrollment)
    (mirror/".rv-agent-repo-binding").write_text(enrollment)
    return {**sets["alpha"],"repo":{"initial":initial,"feature":first,"middle":middle,"current":current,"later":later},
            "published_pr":pr,"ds":ds,"real":real,"mirror":mirror,"git":git}
