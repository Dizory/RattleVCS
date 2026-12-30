#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Paired notifications, read cursors and immediate ACL removal, synthetic users only."""
import hashlib
import ipaddress
from pathlib import Path
import re
import runpy
import sys

shared = runpy.run_path(str(Path(__file__).with_name("verify-native-collaboration.py")))
check, value, repo, login, owner_post, grant = (shared[k] for k in ("check","value","REPO","login","owner_post","grant"))
user = "notify-peer"
route = repo + "/notifications"
other = "/r/other-notices"
one, two, visible, unrelated = "A specified mention", "Request a reply", "Second project", "Different user"


def article(page, title):
    rows = [r for r in re.findall(r'<article class="ws-item[^"]*">.*?</article>',page,re.S) if title in r]
    check(rows, "entry for " + title)
    return rows[0]


def run(ip, password, reopen):
    owner = login(ip,"owner",password)
    temporary = hashlib.sha256(("fixture/"+password).encode()).hexdigest()
    if not reopen:
        owner_post(owner,"/settings","/users",dict(username=user,role="reader",password=temporary))
        grant(owner, user,"viewer")
    client = login(ip,user,temporary)
    csrf = value(client.page(route),"csrf")
    unread = route+"?tab=unread"
    saved = route+"?tab=saved&scope=all"
    mentions = route+"?tab=mentions&scope=all"

    def send(action,status=303,**fields):
        return client.page(route,dict(action=action,csrf=csrf,**fields),status)

    def toggle(action,row,where=route,status=303):
        data = dict(action=action,csrf=csrf,origin=value(row,"origin"),seq=value(row,"seq"))
        return client.page(where,data,status)

    if reopen:
        check(one in client.page(saved) and two in client.page(unread), "saved and unread preserved across restart")
        check(visible not in client.page(saved) and unrelated not in client.page(mentions), "scope and mention boundaries persist")
        toggle("unsave",article(client.page(saved),one))
        check(one not in client.page(saved), "unsaved event")
        check('value="participating" selected' in client.page(route), "watch mode restored")
        print("Verified notification preferences, saved state and unread override after restart.")
        return

    owner_csrf = value(owner.page(route),"csrf")
    owner.page("/repos",dict(csrf=owner_csrf,slug="other-notices"),303)
    grant(owner,user,"viewer",other+"/settings")
    send("watch",mode="participating")
    send("watch",400,mode="unknown")
    client.page(route,dict(action="watch",mode="all",csrf="0"*43),403)

    def create(root,title,text):
        return owner.page(root+"/issues/create", dict(csrf=owner_csrf,slug=root.rsplit("/",1)[1],
                         title=title,description=text),303)

    create(repo,one,"Please review this @notify-peer.")
    create(repo,unrelated,"@notify-peer2, a@notify-peer or @notify-peer-extra")
    issue=create(repo,two,"This original issue has no mention.")
    first=client.page(unread)
    check(one in first and unrelated not in first and two not in first, "participant filter and exact mention")
    cursor={key:value(first,key) for key in ("events","work")}
    comment=shared["form"](owner.page(issue),repo+"/issues/comment","id")
    owner.page(repo+"/issues/comment",dict(comment,body="Can @notify-peer check?"),303)
    create(other,visible,"@notify-peer Look at the other project.")
    global_mentions = client.page(mentions)
    check(all(title in global_mentions for title in (one,two,visible)) and unrelated not in global_mentions,
          "authorized mentions from issues and replies")
    check(visible not in client.page(route+"?tab=mentions"),"local scope")
    toggle("save",article(global_mentions,one))
    toggle("save",article(global_mentions,visible),other+"/notifications")
    check(visible in client.page(saved) and one in client.page(saved), "cross-project saved items")
    send("read-all", **cursor)
    check(one not in client.page(unread) and two in client.page(unread), "read cursor cannot consume a later notification")
    row=article(client.page(unread),two)
    toggle("read",row)
    check(two not in client.page(unread),"mark read")
    toggle("unread",row)
    check(two in client.page(unread),"mark unread")
    send("watch", mode="off")
    check(two not in client.page(unread) and two in client.page(mentions), "ignore hides inbox without erasing history")
    send("watch",mode="participating")
    grant(owner,user,"none",other+"/settings")
    check(all(visible not in client.page(path) for path in (saved,mentions,route+"?tab=all&scope=all")),
          "revoked project hidden immediately in every global view")
    client.page(other+"/notifications",status=404)
    toggle("read",article(global_mentions,visible),other+"/notifications",404)
    print("Verified mentions, read/unread, cursor race, ignore, save, global filtering and immediate ACL checks.")


if __name__ == "__main__":
    ip=ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([],["--reopen"]), "unexpected test flags")
    pw=sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}",pw), "test password shape")
    run(str(ip),pw,"--reopen" in sys.argv)
