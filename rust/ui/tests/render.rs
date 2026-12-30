// SPDX-License-Identifier: MIT
use rv_ui::*;
fn slug(s:&str)->Slug<'_>{Slug::from_catalog(s).unwrap()}
fn session(role:Role)->Session<'static>{
    Session{actor:Account{name:"<script>alert(1)</script>",role},
        csrf:Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap()}
}
fn c<'a>(role:Role,repos:&'a[Slug<'a>])->Chrome<'a>{Chrome{locale:Locale::En,diff_layout:Default::default(),session:session(role),visible_repos:repos,query:"",notice:None}}
#[test] fn exact_login_contract(){
    for l in [Locale::Ru,Locale::En]{
        let page=login(l,Some(Notice{text:r#"<img src=x onerror=alert(1)> & "bad""#,russian_fallback:false}));
        assert!(page.contains(r#"class="auth-card signin-wrap""#));
        assert!(page.contains(r#"aria-describedby="signin-feedback""#));
        assert!(page.contains(r#"action="/login" method="post""#));
        assert!(page.contains(r#"autocomplete="current-password""#));
        assert_eq!(page.matches(r#"name="password""#).count(),1);
        assert!(page.contains(r#"id="signin-password" name="password" type="password""#));
        assert!(page.contains(r#"type="button" aria-controls="signin-password""#));
        let labels=if l==Locale::Ru{("Показать пароль","Скрыть пароль")}else{("Show password","Hide password")};
        assert!(page.contains(&format!(r#"aria-label="{}" data-hide="{}" hidden"#,labels.0,labels.1)));
        assert_eq!(page.matches("<script").count(),1);
        let script=include_str!("../assets/signin.js");
        assert!(page.contains(&format!("<script>{script}</script>")));
        assert!(!script.contains(".value")&&!script.contains("fetch("));
        assert!(page.contains(r#"name="return_to" value="/login""#));
        assert!(!page.contains("<img src"));
        assert!(!page.contains("name=\"csrf\""));
        assert!(page.contains("&lt;img src=x onerror=alert(1)&gt; &amp; &quot;bad&quot;"));
    }
    assert!(std::str::from_utf8(CSS).unwrap().contains(".forge-signin"));
    assert!(HTML_HEADERS.contains(&("Cache-Control","no-store")));
    assert!(HTML_HEADERS.contains(&("Referrer-Policy","same-origin")));
}
#[test]
fn password_setup_is_an_independent_localized_form() {
    for l in [Locale::Ru, Locale::En] {
        let page = password_reset(l, "<name>", "form-proof", Some(ResetError::Mismatch));
        assert!(page.contains(r#"action="/login?reset" method="post""#));
        assert!(page.contains(r#"name="return_to" value="/login?reset""#));
        assert!(page.contains(r#"name="csrf" value="form-proof""#));
        assert!(page.contains(r#"aria-controls="repeat-password""#));
        assert!(page.contains("&lt;name&gt;") && !page.contains("<name>"));
        assert_eq!(page.matches(r#"autocomplete="new-password""#).count(), 2);
        assert_eq!(page.matches("<script>").count(), 1);
        assert!(!page.contains("current-password") && !page.contains("__Host-rvreset"));
        assert!(page.contains(if l == Locale::Ru {
            "Пароли не совпадают"
        } else {
            "The passwords don’t match"
        }));
    }
}
#[test] fn malformed_csrf_and_slug_are_refused(){
    for bad in [""," short ","abc<script>", "Aééé", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!"]{assert!(Csrf::from_session(bad).is_none());}
    for bad in ["","-x","X","x-","x/y","x%2Fy","x?y","x;y","<x>","x\n"]{assert!(Slug::from_catalog(bad).is_none());}
}
#[test] fn catalogue_visibility_is_not_a_presentation_fallback(){
    let listed=[slug("field-work")];let hidden=[slug("projects")];
    let view=c(Role::Reader,&listed);
    assert_eq!(repositories(view,&hidden,true).unwrap_err(),Denial::UnknownRepository);
    let html=repositories(view,&listed,true).unwrap();
    assert!(!html.contains(r#"action="/repos""#));
    assert!(!html.contains(r#"href="/settings""#));
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}
#[test] fn owner_and_repository_permissions_are_both_required(){
    let list=[slug("field-work")];
    let mut repo=RepoChrome{slug:list[0],active:RepoTab::Settings,features:RepoFeatures::default(),detail:false,branch:None};
    let u=Account{name:"writer",role:Role::Writer};
    assert_eq!(repository_access(c(Role::Owner,&list),repo,&[u],&[]).unwrap_err(),Denial::NotOwner);
    repo.features.admin=true;
    assert_eq!(repository_access(c(Role::Reader,&list),repo,&[u],&[]).unwrap_err(),Denial::NotOwner);
    assert_eq!(accounts(c(Role::Writer,&list),&[u]).unwrap_err(),Denial::NotOwner);
    let out=repository_access(c(Role::Owner,&list),repo,&[u],&[RepositoryGrant{user:u,grant:Grant::Contributor}]).unwrap();
    assert!(out.contains(r#"action="/access""#));
    assert!(out.contains(r#"name="slug" value="field-work""#));
    assert!(out.contains(r#"name="level" value="none""#));
    assert!(out.contains(r#"name="csrf" value="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#));
}
#[test] fn pat_issue_uses_authoritative_writable_subset_and_secret_is_ephemeral(){
    let repos=[slug("field-work"),slug("projects")];let allowed=&repos[..1];
    let token=Pat{id:PatId::from_store("Abcdefgh-ijkl_mnopqrsA").unwrap(),label:"\"><img src=x>",slug:repos[0],scope:Scope::Write,expires_at:951_868_799};
    let blocked=tokens(c(Role::Reader,&repos),&[token],&repos,0,None);
    assert!(!blocked.contains(r#"name="scope" value="write""#));
    let out=tokens(c(Role::Writer,&repos),&[token],allowed,951_868_799,Some(IssuedPat("fake<&>")));
    assert!(out.contains(r#"name="scope" value="write""#));
    assert_eq!(out.matches(r#"<option value="projects">projects</option>"#).count(),1);
    assert_eq!(out.matches("fake&lt;&amp;&gt;").count(),1);
    assert!(out.contains("2000-02-29T23:59:59+00:00"));
    assert!(out.contains(r#"action="/tokens/revoke""#));
    assert!(out.contains(r#"name="id" value="Abcdefgh-ijkl_mnopqrsA""#));
    assert!(!out.contains("<img src=x>"));
    let plain=tokens(c(Role::Writer,&repos),&[token],allowed,0,None);
    assert!(!plain.contains("fake"));
    assert!(!plain.contains("token-secret"));
}
fn repo<'a>(s:Slug<'a>)->RepoChrome<'a>{RepoChrome{slug:s,active:RepoTab::Code,features:RepoFeatures::default(),detail:false,branch:None}}
#[test] fn code_tree_and_archives_escape_both_paths_and_repository_html(){
    use rv_ui::code::*;
    let repos=[slug("field-work")];let root=repo(repos[0]);let branches=["feature/тест"];
    let file=Entry{name:"<x>.rs",path:"nested/#?<x>.rs",directory:false};
    let entries=[file];let commit=Commit{oid:Oid::from_git("1234567890123456789012345678901234567890").unwrap(),subject:"<script>run</script>"};
    let commits=[commit];
    let request=Code{repo:root,permission:Permission::Viewer,branch:branches[0],branches:&branches,path:"",
        node:Node::Tree{entries:&entries,omitted:false},commits:&commits,tip:None,
        readme:ReadmeStatus::Existing(Readme{path:"README.md",preview:Node::Text("# Project\n[shown](https://example.invalid) <svg onload=alert(1)>")}),
        tags:None,actions:Actions{named_branches:true,delete_branch:true,lfs:true,archive:true,commit_details:true},canonical_origin:Some("https://user@attack.invalid")};
    let html=render(c(Role::Reader,&repos),request).unwrap();
    assert!(html.contains("path=nested%2F%23%3F%3Cx%3E.rs"));
    assert!(html.contains("archive.zip?branch=feature%2F"));
    assert!(html.contains("&amp;oid=1234567890123456789012345678901234567890"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("attack.invalid"));
    assert!(!html.contains("example.invalid"));
    assert!(!html.contains("<svg onload"));
    assert!(html.contains("&lt;svg onload=alert(1)&gt;"));
    assert!(!html.contains(r#"action="/branches""#));
    assert!(!html.contains("git lfs track"));
    assert!(html.contains(r#"id="clone-url" class="sr-only">/git/field-work.git"#));
}
#[test] fn file_view_preserves_source_and_does_not_number_lfs_or_binary_metadata(){
    use rv_ui::code::*;
    let repos=[slug("field-work")];
    let text="\n\t</code><script>1</script>\r\nЮ\n";
    let req=Code{repo:repo(repos[0]),permission:Permission::Viewer,branch:"main",branches:&["main"],
        path:"src/тест.rs",node:Node::Text(text),commits:&[],tip:None,readme:ReadmeStatus::Hidden,
        tags:None,actions:Actions{lfs:true,..Actions::default()},canonical_origin:None};
    let view=|node|render(c(Role::Reader,&repos),Code{node,..req}).unwrap();
    let html=view(Node::Text(text));
    assert!(html.contains(&format!("3 lines · {} B",text.len())));
    assert!(html.contains(r##"id="L2"><a href="#L2" tabindex="-1" aria-label="Line 2""##));
    assert!(html.contains(&format!("<code>{}<br aria-hidden=\"true\"></code>",escape(text))));
    assert!(!html.contains("<script>"));
    assert!(view(Node::Text("")).contains("The file is empty."));
    let pointer=format!("version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 10000\n","a".repeat(64));
    let source=view(Node::Text(&pointer));
    assert!(source.contains(&format!("<code>{pointer}</code>")));
    for node in [Node::Text(&pointer),Node::Binary,Node::Limited,Node::Unavailable,Node::Text("")]{
        assert!(!view(node).contains("source-lines"));
    }
}
#[test]
fn scoped_merge_requires_live_ancestry_and_a_writer_and_shows_the_result(){
    use rv_ui::{code::{Oid,Permission},pr::*};
    let repos=[slug("field-work")];
    let mut r=repo(repos[0]);r.features.compare=true;
    let a=Oid::from_git("1111111111111111111111111111111111111111").unwrap();
    let b=Oid::from_git("2222222222222222222222222222222222222222").unwrap();
    let p=Pull{id:42.try_into().unwrap(),author:"opening",created:0,reviews:None,title:"Change",source:"feature/x",target:"main",state:State::Open,draft:false,body:"",comment_count:0};
    let x=Compare{status:Merge::FastForward,current_source:Some(a),current_target:Some(b),merge_base:Some(b),ahead:Some(2),behind:Some(0),..Default::default()};
    let v=PullDetail{repo:r,permission:Permission::Contributor,pull:p,source_oid:Some(a),target_oid:Some(b),merged_oid:None,merged_by:None,description:"",
        publication:Publication::None,comparison:x,comments:&[],comments_truncated:false,after:None,actions:Actions{merge:true,..Default::default()}};
    let render=|s|review(c(Role::Writer,&repos),s).unwrap();
    let page=render(v);
    assert!(page.contains(r#"<details class="pr-fast-forward" name="pr-confirmation">"#)&&page.contains(r#"action="/r/field-work/pulls/merge" method="post""#));
    assert!(page.contains("Confirm merge")&&!page.contains(r#"action="/pulls/merge""#));
    for (field,val) in [("id","42"),("slug","field-work"),("expected_source",a.as_str()),("expected_target",b.as_str())]{
        assert!(page.contains(&format!(r#"name="{field}" value="{val}""#)));
    }
    let disabled=|q:PullDetail<'_>|{
        let body=review(c(Role::Writer,&repos),q).unwrap();
        assert!(!body.contains("pulls/merge") && !body.contains("pulls/update-branch") && !body.contains("pulls/squash"));
    };
    assert!(!page.contains("pulls/update-branch"));
    assert!(!review(c(Role::Reader,&repos),v).unwrap().contains("pulls/merge"));
    disabled(PullDetail{permission:Permission::Viewer,..v});
    disabled(PullDetail{actions:Actions::default(),..v});
    for publication in [Publication::Blocked,Publication::Pending]{disabled(PullDetail{publication,..v})}
    for state in [State::Closed,State::Merged]{disabled(PullDetail{pull:Pull{state,..p},..v})}
    for comparison in [Compare{current_source:None,..x},Compare{current_target:Some(a),..x},Compare{merge_base:None,..x},
        Compare{ahead:Some(0),..x},Compare{behind:Some(1),..x},Compare{status:Merge::Diverged,..x},Compare{merge_conflict:true,..x}]{
        disabled(PullDetail{comparison,..v});
    }
    let problem=render(PullDetail{comparison:Compare{merge_conflict:true,status:Merge::Stale,..x},..v});
    let updates=[Update{tip:b,source:false,kind:UpdateKind::Push},Update{tip:a,source:true,kind:UpdateKind::Push}];
    let updated=render(PullDetail{comparison:Compare{
        versions:Versions{last_review:None,updates:&updates,selected:None},status:Merge::Stale,..x},..v});
    assert!(updated.contains(r#"href="/r/field-work/pulls/42/revisions/2""#));
    assert!(updated.contains("Review updates"));
    assert!(updated.contains(r#"href="/r/field-work/pulls/42/files""#));
    assert!(!updated.contains("close this request") && !updated.contains(r#"id="pull-merge""#));
    assert!(!page.contains("pr-version-history") && !page.contains(r#"name="revision""#));
    let versions=Versions{last_review:None,updates:&updates,selected:Some(2)};
    let revised=render(PullDetail{comparison:Compare{versions,..x},..v});
    assert!(revised.contains(r#"name="revision" value="2""#));
    assert!(revised.contains(r#"name="return_to" value="/r/field-work/pulls/42/revisions/2""#));
    assert!(revised.contains(r#"href="/r/field-work/pulls/42/revisions/2/commits""#));
    assert!(revised.contains(r#"href="/r/field-work/pulls/42/revisions/1/files""#));
    disabled(PullDetail{comparison:Compare{versions,current_source:Some(b),..x},..v});
    let ancestor=Oid::from_git("3333333333333333333333333333333333333333").unwrap();
    let tree=Oid::from_git("4444444444444444444444444444444444444444").unwrap();
    let three=Compare{status:Merge::ThreeWay,merge_base:Some(ancestor),merge_tree:Some(tree),behind:Some(1),..x};
    let approved=PullDetail{pull:Pull{title:"</textarea><b>escaped</b>",..p},comparison:three,..v};
    let clean=render(approved);
    let revised_three_way=render(PullDetail{comparison:Compare{versions,..three},..approved});
    assert!(revised_three_way.contains(r#"name="revision" value="2""#));
    assert!(clean.contains(r#"action="/r/field-work/pulls/merge-commit" method="post""#));
    assert!(clean.contains(r#"action="/r/field-work/pulls/update-branch" method="post""#));
    assert!(clean.contains(r#"action="/r/field-work/pulls/squash" method="post""#));
    assert_eq!(clean.matches(r#"name="pr-confirmation""#).count(),3);
    let form=clean.split_once(r#"id="pull-update-branch""#).unwrap().1.split_once("</form>").unwrap().0;
    for (field,oid) in [("source",a),("target",b),("ancestor",ancestor),("tree",tree)]{
        assert!(form.contains(&format!(r#"name="expected_{field}" value="{}""#,oid.as_str())));
    }
    assert!(form.contains("The target stays unchanged"));
    assert!(!form.contains("name=\"subject\"")&&!form.contains("name=\"description\""));
    let changed = Versions {last_review:None, selected:Some(1), updates:&[Update{tip:a,source:true,kind:UpdateKind::BranchUpdate}] };
    let synced=render(PullDetail{comparison:Compare{versions:changed,..x},..v});
    assert!(synced.contains("Branch updated") && synced.contains("Review the new version before merging."));
    assert!(synced.contains("pulls/merge") && !synced.contains("pulls/update-branch"));
    let stale=render(PullDetail{comparison:Compare{versions:changed,merge_conflict:true,update_conflict:true,..x},..v});
    assert!(stale.contains("Branch update stopped.") && stale.contains("/pulls/42/revisions/1"));
    assert!(!stale.contains("pulls/update-branch")&&!stale.contains("pulls/merge"));
    assert!(clean.contains("&lt;/textarea&gt;&lt;b&gt;escaped&lt;/b&gt;"));
    assert!(!clean.contains(r#"action="/r/field-work/pulls/merge""#));
    for (field,val) in [("expected_ancestor",ancestor.as_str()),("expected_tree",tree.as_str())]{
        assert!(clean.contains(&format!(r#"name="{field}" value="{val}""#)));
    }
    let paths=[Conflict{path:"a <file>",reason:Some(ConflictReason::Binary),comparison_file:None}];
    for comparison in [Compare{merge_base:None,..three},Compare{merge_tree:None,..three},
        Compare{merge_base:Some(a),..three},Compare{behind:Some(0),..three},Compare{ahead:None,..three},
        Compare{versions:Versions{last_review:None,updates:&updates,selected:Some(1)},..three},
        Compare{versions:Versions{last_review:None,updates:&updates,selected:None},..three},
        Compare{current_target:None,..three},Compare{current_source:Some(b),..three},
        Compare{conflicts:&paths,..three},Compare{conflict_count:Some(1),..three},
        Compare{merge_conflict:true,..three},Compare{status:Merge::Unsupported,..three}]{
        disabled(PullDetail{comparison,..v});
    }
    disabled(PullDetail{actions:Actions::default(),..approved});
    disabled(PullDetail{permission:Permission::Viewer,..approved});
    let conflict=render(PullDetail{comparison:Compare{status:Merge::Conflicted,conflicts:&paths,..three},..v});
    assert!(conflict.contains("a &lt;file&gt;")&&conflict.contains("git switch feature/x")&&!conflict.contains("pulls/merge"));
    assert!(problem.contains(r#"role="alert""#)&&problem.contains(r#"href="/r/field-work/pulls/42""#));
    let merged=render(PullDetail{pull:Pull{state:State::Merged,target:"release/x",..p},merged_by:Some("<writer>"),merged_oid:Some(a),..v});
    assert!(merged.contains("&lt;writer&gt;")&&merged.contains(r#"href="/r/field-work?branch=release%2Fx""#));
    assert!(!merged.contains("expected_head=")&&!merged.contains("pulls/merge"));
    r.features.compare=false;
    disabled(PullDetail{repo:r,..v});
    r.features.compare=true;r.features.large=true;r.features.large_pr=true;
    disabled(PullDetail{repo:r,..v});
}

#[test]
fn pull_file_tabs_keep_only_the_selected_versions_inline_notes() {
    use rv_ui::{code::Oid, pr::*};
    let repos = [slug("project")];
    let mut repo = repo(repos[0]);
    repo.features.compare = true;
    let pull = Pull {
        id: 42.try_into().unwrap(), author: "writer", created: 0, title: "Changes",
        source: "work", target: "main", state: State::Open, draft: false, body: "", comment_count: 2, reviews: None,
    };
    let target = Oid::from_git("1111111111111111111111111111111111111111").unwrap();
    let source = Oid::from_git("2222222222222222222222222222222222222222").unwrap();
    let files = [commit::Change { path: "doc.txt", before: None, after: Some(0o100644) }];
    let patch = commit::Patch::Text { before: "", after: "added\n" };
    let line = Line::parse("file=1&line=R1").unwrap();
    let comment = |number, body| Comment {
        number: std::num::NonZeroU32::new(number).unwrap(),
        author: "writer",
        created: 0,
        body,
    };
    let original = line.checked_prefix(repo.slug, pull.id, "doc.txt", patch).unwrap() + "Original note";
    let revised = line.versioned_prefix(repo.slug, pull.id, "doc.txt", patch, Some(2)).unwrap() + "Updated note";
    let comments = [comment(1, &original), comment(2, &revised)];
    let render = |tab, selected| versioned_revisions(
        c(Role::Writer, &repos), repo, pull, tab,
        Reviewed::Available {
            review: compare::Review {
                pull: compare::Pull::None,
                base: compare::Branch { name: pull.target, tip: target },
                head: compare::Branch { name: pull.source, tip: source },
                mode: compare::Mode::Changes, fork: compare::Fork::Unique(target),
                ahead: 1, behind: 0, merge: None, commits: &[],
                files: Some(&files), selected: 0, patch: Some(patch),
            },
            head_current: true,
            lines: ReviewLines { can_review: true, selected: Some(line), comments: &comments, can_comment: true, can_manage: true, viewed: [0; 32] },
        },
        Versions {last_review:None, selected, updates: &[Update{tip:source,source:true,kind:UpdateKind::Push};2] },
    ).unwrap();
    let original = render(ReviewTab::Files, None);
    assert!(original.contains("Original note"));
    assert!(!original.contains("Updated note") && !original.contains(r#"name="revision""#));
    let revised = render(ReviewTab::Files, Some(2));
    assert!(revised.contains("Updated note") && !revised.contains("Original note"));
    assert!(revised.contains(r#"name="revision" value="2""#));
    assert!(revised.contains(r#"name="return_to" value="/r/project/pulls/42/revisions/2/files?file=1&amp;line=R1""#));
    assert!(revised.contains(r##"href="/r/project/pulls/42/revisions/2/files?file=1#R1""##));
    let old = render(ReviewTab::Commits, Some(1));
    assert!(old.contains(r#"href="/r/project/pulls/42">"#));
    assert!(old.contains(r#"href="/r/project/pulls/42/revisions/1/files""#));
}

#[test] fn pr_form_only_for_same_reviewed_refs_and_enabled_authorized_route(){
    use rv_ui::{code::{Oid,Permission},pr::*};
    let repos=[slug("field-work")];let mut r=repo(repos[0]);let a=Oid::from_git("1111111111111111111111111111111111111111").unwrap();
    let b=Oid::from_git("2222222222222222222222222222222222222222").unwrap();
    let p=Pull{id:42.try_into().unwrap(),author:"writer",created:0,title:"<script>title</script>",reviews:None,source:"feature/x",target:"main",state:State::Open,draft:false,body:"",comment_count:0};
    let change=[Change{path:"<file>",state:ChangeState::Modified,diff:Diff::Text("@@\n+<script>bad</script>"),executable:None}];
    let v=PullDetail{repo:r,permission:Permission::Owner,pull:p,source_oid:Some(a),target_oid:Some(b),merged_oid:None,merged_by:None,description:"",
        publication:Publication::None,comparison:Compare{status:Merge::Ready,current_source:Some(a),current_target:Some(b),changes:Some(&change),..Compare::default()},
        comments:&[],comments_truncated:false,after:None,actions:Actions{create:true,merge:true,close:true,comment:true}};
    let page=detail(c(Role::Owner,&repos),v).unwrap();
    assert!(page.contains(r#"action="/pulls/merge""#)&&page.contains(r#"name="expected_source" value="1111111111111111111111111111111111111111""#));
    assert!(page.contains(r#"name="return_to" value="/r/field-work/pulls/42""#));
    assert!(!page.contains("<script>")&&page.contains("&lt;script&gt;bad&lt;/script&gt;"));
    let stale=detail(c(Role::Owner,&repos),PullDetail{comparison:Compare{current_source:None,..v.comparison},..v}).unwrap();
    assert!(!stale.contains(r#"action="/pulls/merge""#));
    let preview=detail(c(Role::Owner,&repos),PullDetail{comparison:Compare{status:Merge::FastForward,..v.comparison},..v}).unwrap();
    assert!(preview.contains("Fast-forward possible")&&!preview.contains(r#"action="/pulls/merge""#));
    let moved=detail(c(Role::Owner,&repos),PullDetail{comparison:Compare{status:Merge::FastForward,current_target:Some(a),..v.comparison},..v}).unwrap();
    assert!(moved.contains("Comparison out of date")&&!moved.contains("Fast-forward possible"));
    let pending=detail(c(Role::Owner,&repos),PullDetail{publication:Publication::Pending,..v}).unwrap();
    assert!(!pending.contains(r#"action="/pulls/merge""#)&&!pending.contains(r#"action="/pulls/close""#)&&!pending.contains(r#"action="/pulls/comment""#));
    let read_only=detail(c(Role::Reader,&repos),v).unwrap();
    assert!(!read_only.contains(r#"action="/pulls/merge""#)&&!read_only.contains(r#"action="/pulls/close""#));
    r.features.compare=true;
    let active=PullDetail{repo:r,..v};
    let owner=review(c(Role::Owner,&repos),active).unwrap();
    assert!(owner.contains(r#"action="/r/field-work/pulls/comment""#)&&owner.contains(r#"action="/r/field-work/pulls/close""#));
    assert!(!owner.contains(r#"action="/pulls/"#)&&!owner.contains("pulls/merge"));
    let read_only=review(c(Role::Reader,&repos),PullDetail{permission:Permission::Viewer,..active}).unwrap();
    assert!(read_only.contains(r#"id="pull-comment""#)&&!read_only.contains(r#"id="pull-close""#));
    let blocked=review(c(Role::Owner,&repos),PullDetail{publication:Publication::Blocked,..active}).unwrap();
    assert!(blocked.contains(r#"id="pull-close""#)&&!blocked.contains(r#"id="pull-comment""#));
    for inactive in [PullDetail{publication:Publication::Pending,..active},
        PullDetail{pull:Pull{state:State::Closed,..p},..active},PullDetail{pull:Pull{state:State::Merged,..p},..active},
        PullDetail{actions:Actions::default(),..active}]{
        let html=review(c(Role::Owner,&repos),inactive).unwrap();
        assert!(!html.contains(r#"id="pull-comment""#)&&!html.contains(r#"id="pull-close""#));
    }
    let full=review(c(Role::Owner,&repos),PullDetail{pull:Pull{comment_count:128,..p},..active}).unwrap();
    assert!(full.contains("limit of 128 comments")&&!full.contains(r#"id="pull-comment""#)&&full.contains(r#"id="pull-close""#));
    r.features.large=true;r.features.large_pr=true;
    let large=detail(c(Role::Owner,&repos),PullDetail{repo:r,comparison:Compare{status:Merge::ThreeWay,..v.comparison},..v}).unwrap();
    assert!(!large.contains(r#"action="/pulls/merge""#));
}
