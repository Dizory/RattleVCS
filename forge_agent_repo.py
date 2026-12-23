"""Reachability-limited reads; never expose storage path, raw OID lookup or secrets."""
import time
import forge_git as git
import forge_large_mode as mode
from forge_agent_domain import Denied,BadRequest,Unavailable

def read_repo(domain,op,token,audience,args):
    svc=domain.server;slug=domain.slug
    def allowed():
        if domain.principal(token,audience,scope="repo.read") is None:raise Denied("not permitted")
    allowed()
    if op=="repo_branches" and args:raise BadRequest("unsupported parameters")
    branch=args.get("branch","main");path=args.get("path","");section=args.get("section","tree");tip=args.get("expected_tip")
    if set(args)-{"branch","path","section","expected_tip"} or section not in ("tree","file","history") or not isinstance(path,str) or not git.forge_refs.good_branch(branch):raise BadRequest("invalid repository query")
    try:
        parts=git._path_parts(path)
        if section=="file" and not parts or section=="history" and parts:raise BadRequest("invalid path for section")
        if tip is not None:
            if not isinstance(tip,str) or len(tip)!=40 or any(c not in "0123456789abcdef" for c in tip):raise BadRequest("invalid expected tip")
        with svc.transaction(slug):
            allowed();repo=git.repo_path(svc.root,slug);large=mode.mode(repo)
            if large:
                import forge_large_browse as browse
                import forge_large_browse_routes as routes
                import forge_large_multi as multi
                import forge_large_graph as graph
                repo=routes._repository(svc,slug);multi_enabled=getattr(svc,"branch_enabled",False)
                if not svc.stream_slots.acquire(False):raise Unavailable("repository busy")
                try:
                    if multi_enabled:heads=multi.heads(repo)
                    else:
                        head=graph.tip(repo);heads={"main":head} if head else {}
                    if op=="repo_branches":result={"branches":heads,"default":"main"}
                    else:
                        result=browse.view(repo,expected_tip=tip,section=section,path=tuple(path.split("/")) if path else (),deadline=time.monotonic()+browse.READ_SECONDS,branch=branch,multiref=multi_enabled)
                finally:svc.stream_slots.release()
            elif op=="repo_branches":
                result={"branches":git._ReadRepository(repo).refs,"default":"main"}
            else:
                snap=git.snapshot(svc.root,slug,branch,path)
                current=snap["commits"][0]["oid"] if snap["commits"] else None
                if tip is not None and current!=tip:raise BadRequest("stale tip")
                if section=="history":result={"tip":current,"commits":snap["commits"],"bounded_first_parent":True}
                elif section=="file" and snap["kind"]=="blob":result={k:snap[k] for k in ("path","text","binary","preview_limited")}
                elif section=="tree" and snap["kind"]=="tree":result={k:snap[k] for k in ("path","entries","entries_omitted")}
                else:raise BadRequest("invalid view")
                result["tip"]=current
            allowed()
            return result
    except (ValueError,TypeError,FileNotFoundError) as e:raise BadRequest("invalid or unavailable repository view") from None

def open_pr(domain,subject,args):
    svc=domain.server;slug=domain.slug
    def allowed():
        from forge_agent_identity import authenticate
        with svc.store._connection(snapshot=True) as db:
            if authenticate(db,subject.token,audience=subject.audience,slug=slug,scope="pr.write") is None:raise Denied("forbidden")
    a,b=args["source"],args["target"]
    if not git.forge_refs.good_branch(a) or not git.forge_refs.good_branch(b) or a==b:raise BadRequest("invalid branches")
    allowed()
    with svc.transaction(slug):
        allowed()
        path=git.repo_path(svc.root,slug)
        if mode.mode(path):
            from forge_pull_routes import large_available
            from forge_large_browse_routes import _repository
            from forge_large_compare import heads
            _repository(svc,slug)
            if not large_available(svc,path):raise BadRequest("large PRs disabled")
            h=heads(svc.root,slug);sa,ta=h.get(a),h.get(b)
        else:
            from forge_compare import _read_pair
            _,sa,ta=_read_pair(svc.root,slug,a,b)
        if not sa or not ta or (sa,ta)!=(args["expected_source"],args["expected_target"]):raise BadRequest("stale branches")
        return svc.pull.open(slug,actor=subject,title=args["title"],body=args["body"],source=a,target=b,source_oid=sa,target_oid=ta)

def merge_pr(domain, subject, args):
    """Experimental manual service merge; exact open PR, FF only."""
    from forge_pr import PRConflict
    from forge_pull_routes import observe
    import forge_compare as comparison
    svc, slug = domain.server, domain.slug
    if set(args) != {"number", "expected_source", "expected_target"}:
        raise BadRequest("explicit PR and exact expected tips required")
    with svc.transaction(slug, write=True):
        if mode.mode(git.repo_path(svc.root, slug)):
            raise BadRequest("service merge is not enabled for Large repositories")

        def publish(source,target,soid,toid,**hooks):
            try:
                return comparison.merge_ff(svc.root,slug,source,target,soid,toid,**hooks)
            except comparison.Conflict:
                raise PRConflict("branches changed or cannot fast-forward") from None

        row = svc.pull.merge(slug,args["number"],actor=subject,publish=publish,
                             observe=observe(svc.root,slug),
                             expected=(args["expected_source"],args["expected_target"]))
        # A merge-only token must not gain read access to private PR content.
        return {key:row[key] for key in ("number","status","merged_oid")}
