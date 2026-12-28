"""Private repo-scoped HTTP integration. No PR endpoint accepts an arbitrary object ID to browse."""
import re
from contextlib import contextmanager, nullcontext
import forge_auth as auth
import forge_thread
import forge_compare as cmp
import forge_merge3 as three
import forge_git as git
import forge_pr as prs

ROUTE=re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/pulls(?:/([1-9][0-9]{0,8}))?")
MUTATIONS={"/pulls/create","/pulls/merge","/pulls/close","/pulls/comment"}
def positive(v):
    if not isinstance(v,str) or not re.fullmatch(r"[1-9][0-9]{0,8}",v):raise ValueError("Invalid entry")
    return int(v)
def card(r):
    return dict(r,id=r["number"],state=r["status"],description=r["body"])
def large_available(svc,path):
    import forge_history_profile as history
    import forge_large_tag_profile as tags
    return (getattr(svc,"large_pr_enabled",False) and getattr(svc,"stream_enabled",False)
            and getattr(svc,"branch_enabled",False) and (getattr(svc,"large_tags_enabled",False) or not tags.tags_enabled(path)) and (getattr(svc,"history_enabled",False) or not history.is_extended(path)))

@contextmanager
def _slot(svc):
    from forge_server import Busy
    if not svc.stream_slots.acquire(False): raise Busy()
    try:yield
    finally:svc.stream_slots.release()

def observe(root,slug):
    def witness(branch):
        import forge_large_mode as mode
        if mode.mode(git.repo_path(root,slug)):
            # An already recorded intent may require reconciliation even when
            # this boot accepts no new PR requests. Never publish from here.
            from forge_large_pr_publish import ref_witness
            return ref_witness(root,slug,branch,sync=True)
        return cmp.ref_witness(root,slug,branch,sync=True)
    return witness
def recover(server):
    for slug,num in server.pull.pending():
        with server.transaction(slug):
            server.pull.reconcile(slug,num,observe=observe(server.root,slug))
def get(handler,match,query,session,token):
    svc=handler.server;slug,number=match.groups()
    if not auth.good_slug(slug):raise FileNotFoundError()
    if number:
        offset, quoted = forge_thread.page_cursor(query, positive)
    else:
        if set(query) - {"before", "q", "sort"}:
            raise ValueError("Invalid page")
        offset = positive(query["before"]) if "before" in query else None
    with svc.transaction(slug,session[0],session_token=token):
        import forge_large_mode
        repo_path=git.repo_path(svc.root,slug)
        large=forge_large_mode.mode(repo_path)
        if large and not large_available(svc,repo_path):
            return handler.page("error",session,status=409,message="Для этого профиля репозитория запросы на слияние выключены.")
        if large:
            import forge_large_compare as comparison_api
        else:comparison_api=cmp
        permission=svc.store.access(session[0],slug)
        if not number:
            page=svc.pull.browser_list(slug,token,before=offset,q=query.get("q",""),sort=query.get("sort",""))
            refs=sorted(comparison_api.heads(svc.root,slug) if large else git._ReadRepository(repo_path).refs)
            view="pulls";out=dict(slug=slug,permission=permission,branches=refs,pulls=[card(r) for r in page["items"]],
                pulls_truncated=page["next_before"] is not None,next_before=page["next_before"],list_search=page["list_search"])
        else:
            db=svc.pull.detail(slug,positive(number),token,after=offset)
            view="pull";out=dict(slug=slug,permission=permission,pull=card(db),comments=db["comments"],
                                 next_after=db["next_after"],comments_truncated=db["next_after"] is not None,merge_state="unavailable")
            # Pinned tips come ONLY from the trusted repo-scoped PR record. We
            # never open a revision supplied directly in a query or form.
            try:
                with _slot(svc) if large else nullcontext():
                    comparison=comparison_api.compare_pinned(svc.root,slug,db["source"],db["target"],db["source_oid"],db["target_oid"])
            except (FileNotFoundError,cmp.Conflict,ValueError,git.receive_pack.Refused):
                comparison=None
            if comparison:
                c=comparison
                state={"fast-forward":"ready","equal":"already_merged","source-behind":"already_merged","diverged":"diverged","unrelated":"diverged"}.get(c["relation"],"unavailable")
                if (c["current_source_head"],c["current_target_head"])!=(db["source_oid"],db["target_oid"]):state="stale"
                if db["merge_state"]!="none":state="unavailable"
                if not large and state=="diverged" and c["relation"]=="diverged" and db["status"]=="open":
                    try:
                        summary=three.assess(svc.root,slug,db["source"],db["target"],db["source_oid"],db["target_oid"])
                        state=summary["status"] if summary.get("status") in {"mergeable3","conflicted","ambiguous","unsupported"} else "diverged"
                        out.update(merge_base=summary.get("merge_base"),conflicts=summary.get("conflicts",[]),
                                   conflicts_truncated=bool(summary.get("conflicts_truncated")))
                    except (cmp.Conflict,git.receive_pack.Refused,ValueError,FileNotFoundError):
                        state="unavailable"
                out.update(merge_state=state,current_source_oid=c["current_source_head"],current_target_oid=c["current_target_head"],
                    ahead=c["ahead"],behind=c["behind"],commits=c["source_commits"],commits_truncated=c["commits_truncated"],
                    patches_truncated=c.get("patches_truncated",False),
                    changes=[{"path":x["path"],"diff_kind":x.get("diff_kind","not-previewed"),"diff":x.get("diff"),"old_mode":x.get("old_mode"),"new_mode":x.get("new_mode"),"status":{"A":"added","M":"modified","D":"deleted"}[x["status"]]} for x in c["changes"]],
                    changes_truncated=c["truncated"])
        if large:
            import forge_large_browse_routes as browse
            # A bounded comparison may outlive login or a grant. Revalidate
            # against current committed access before releasing any results.
            session,permission=browse._live(svc,slug,session[0],token)
            out.update(permission=permission,large_mode_enabled=True,large_pr_enabled=True)
            if getattr(svc,"large_tags_enabled",False):
                from forge_large_tag_routes import flags
                out.update(flags(svc,repo_path))
        if number:
            from forge_agent_mentions import context as mention_context
            can_reply = db["status"] == "open" and db["merge_state"] == "none"
            out["quote"] = forge_thread.from_thread(db["comments"], quoted, enabled=can_reply)
            out.update(mention_context(svc,slug,"pr",db["number"],token,db["comments"],
                                       open_for_replies=can_reply))
    return handler.page(view,session,**out)
def post(handler,path,data,session,token):
    svc=handler.server;slug=data.get("slug","")
    if not auth.good_slug(slug):raise FileNotFoundError()
    actor=(token,session[2]);observable=observe(svc.root,slug)
    suffix = ""
    number=None if path=="/pulls/create" else positive(data.get("id",""))
    with svc.transaction(slug,session[0],write=path!="/pulls/comment",session_token=token):
        import forge_large_mode
        repo_path=git.repo_path(svc.root,slug)
        large=forge_large_mode.mode(repo_path)
        if large and not large_available(svc,repo_path):
            return handler.page("error",session,status=409,message="Для этого профиля репозитория запросы на слияние выключены.")
        if large:
            import forge_large_compare as comparison_api
        else:comparison_api=cmp
        if path=="/pulls/create":
            a,b=data.get("source",""),data.get("target","")
            if a==b:raise ValueError("Choose different branches")
            if large:
                heads=comparison_api.heads(svc.root,slug)
                if a not in heads or b not in heads:raise FileNotFoundError()
                source_oid,target_oid=heads[a],heads[b]
            else:_,source_oid,target_oid=cmp._read_pair(svc.root,slug,a,b)
            result=svc.pull.open(slug,actor=actor,title=data.get("title",""),body=data.get("description",""),
                                 source=a,target=b,source_oid=source_oid,target_oid=target_oid)
            number=result["number"]
        elif path=="/pulls/comment":
            from forge_agent_mentions import form_target
            comment = svc.pull.comment(slug, number, data.get("body", ""), actor=actor,
                                        mention_agent=form_target(svc, data.get("mention_agent")))
            suffix = forge_thread.comment_suffix("pulls", comment["number"])
        elif path=="/pulls/close":svc.pull.close(slug,number,actor=actor)
        elif path=="/pulls/merge":
            record=svc.pull.detail(slug,number,token)
            if (data.get("expected_source"),data.get("expected_target"))!=(record["source_oid"],record["target_oid"]):
                raise prs.PRConflict("Stale submitted revision")
            # Re-evaluate the exact pair while holding the same repo lock as native publication.
            # Client cannot select a merge algorithm, supply an arbitrary parent or overwrite a ref.
            def publish(source,target,soid,toid,**hooks):
                if large:
                    from forge_large_pr_publish import merge_ff
                    # A submitted form cannot merge a pair whose review snapshot
                    # is unavailable under the same bounded policy as its page.
                    try:cur=comparison_api.compare_pinned(svc.root,slug,source,target,soid,toid)
                    except (FileNotFoundError,ValueError) as exc:raise cmp.Conflict("Pinned comparison unavailable") from exc
                    if cur["relation"]!="fast-forward" or (cur["current_source_head"],cur["current_target_head"])!=(soid,toid):
                        raise cmp.Conflict("Branches changed or cannot fast-forward")
                    return merge_ff(svc.root,slug,source,target,soid,toid,**hooks)
                cur=cmp.compare(svc.root,slug,source,target)
                if (cur["source_head"],cur["target_head"])!=(soid,toid):raise cmp.Conflict("Stale heads")
                if cur["relation"]=="fast-forward":
                    return cmp.merge_ff(svc.root,slug,source,target,soid,toid,**hooks)
                if cur["relation"]=="diverged":
                    return three.merge(svc.root,slug,source,target,soid,toid,actor=session[0],**hooks)
                raise cmp.Conflict("No supported merge")
            with _slot(svc) if large else nullcontext():
                svc.pull.merge(slug,number,actor=actor,observe=observable,publish=publish)
    return handler.redirect(f"/r/{slug}/pulls/{number}{suffix}")
