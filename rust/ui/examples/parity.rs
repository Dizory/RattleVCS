// SPDX-License-Identifier: MIT
//! Deterministic fixtures for the pinned Final2/Login-R2 renderer oracle.
use rv_ui::*;

const FILE: &str = concat!(
    "fn main() {\n",
    "    let x = \"<a>\";\n",
    "\n",
    "    // Кириллица и & в тексте\n",
    "    println!(\"{}\", x);\n",
    "    // A long line checks horizontal scrolling without moving the gutter on a narrow device.\n",
    "}\n",
);

fn main() {
    let args:Vec<_>=std::env::args().skip(1).collect();
    if args.as_slice() == ["--signin-policy"] {
        print!("{SIGNIN_SCRIPT_POLICY}");
        return;
    }
    if args.as_slice() == ["--css"] || args.as_slice() == ["--favicon"] {
        use std::io::Write;
        let body = if args[0] == "--css" { CSS } else { favicon() };
        std::io::stdout().write_all(body).unwrap();
        return;
    }
    let l=Locale::from_code(&args[0]).unwrap();
    let shown=[Slug::from_catalog("field-work").unwrap(),Slug::from_catalog("projects").unwrap()];
    let owner=Account{name:"owner",role:Role::Owner};let writer=Account{name:"writer",role:Role::Writer};
    let reader=Account{name:"reader",role:Role::Reader};
    let actor=match args[1].as_str(){
        "tokens-scoped"=>writer,
        "pull-line-reader"|"pull-line-starter"=>reader,
        _=>owner,
    };
    let session=Session{actor,csrf:Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap()};
    let diff_layout=if args.get(2).is_some_and(|p|p=="--split"){commit::Layout::Split}else{commit::Layout::Unified};
    let c=Chrome{locale:l,diff_layout,session,visible_repos:&shown,query:"",notice:None};
    let accounts_fixture=[owner,writer,reader];
    let repo=RepoChrome{slug:shown[0],active:RepoTab::Code,features:RepoFeatures{admin:true,search:true,compare:true,discussions:true,..RepoFeatures::default()},
             detail:false,branch:None};
    let src=code::Oid::from_git("1111111111111111111111111111111111111111").unwrap();
    let dst=code::Oid::from_git("2222222222222222222222222222222222222222").unwrap();
    let branches=["main","feature/work"];
    let catalog=[code::Entry{name:"src",path:"src",directory:true},code::Entry{name:"README",path:"README",directory:false},
        code::Entry{name:"LICENSE",path:"LICENSE",directory:false}];
    let history=[code::Commit{oid:src,subject:"Add <files> & test"}];
    let tags=[code::Tag{name:"v1",oid:src}];
    let ru = l == Locale::Ru;
    let description = if ru {
        "Добавить поиск по **названию** и описанию. Связано с #41.\n\n- [x] Сохранить фильтры в ссылке\n- [x] Показать число результатов\n- [ ] Проверить на телефоне"
    } else {
        "Search the **title** and description. See #41.\n\n- [x] Keep filters in links\n- [x] Show the number of matches\n- [ ] Check on mobile"
    };
    let reply = if ru {
        "<unsafe> & details\n\n> See #42\n\n> [!TIP]\n> Сохраните ссылку, чтобы повторить поиск.\n\n```text\n- [x] #9\n```"
    } else {
        "<unsafe> & details\n\n> See #42\n\n> [!TIP]\n> Bookmark the link to repeat your search.\n\n```text\n- [x] #9\n```"
    };
    let view = args[1].as_str();
    let filtered = view.ends_with("-filtered");
    let missing = view == "issue-no-results";
    let topics = view.starts_with("discussion-");
    let state = if !filtered { "all" } else if topics { "answered" } else { "open" };
    let terms = if missing { "\"<missing> & #999\"" } else if !filtered { "" }
        else if topics { "author:@me in:comments" } else if view.starts_with("pull-") { "base:main in:comments" } else { "author:@me in:comments" };
    let states = ["all", "open", "closed", "merged", "answered", "unanswered", "locked"];
    let state_q = states.iter().map(|&s| {
        let q = if s == "all" { terms.into() } else { format!("{terms} is:{s}").trim().to_owned() };
        (s.to_string(), q)
    }).collect::<std::collections::BTreeMap<_,_>>();
    let counts = states.iter().map(|&s| {
        let n = if missing {0} else if filtered {match s {"all"=>52,"open"|"answered"=>48,"closed"|"unanswered"=>4,_=>0}}
        else if view=="issue-list" {match s {"all"=>4,"open"=>3,"closed"=>1,_=>0}}
        else {u32::from(s=="all" || s==if topics{"answered"}else{"open"})};
        (s.to_string(),n)
    }).collect();
    let q = &state_q[state];
    let mine = if terms.starts_with("author:@me") {format!("in:comments is:{state}")} else {format!("{q} author:@me").trim().to_owned()};
    let mut comment_hits = std::collections::BTreeMap::new();
    if filtered {
        let excerpt = if ru { "Готово. Проверил переход к ответу и отображение <тегов> & ссылок." }
            else { "Checked the jump to a reply and the display of <tags> & links." };
        comment_hits.insert(42, (if topics {1} else {23}, "writer".into(),excerpt.into()));
    }
    let comment_marks = std::collections::BTreeMap::new();
    let review_q=["all","none","approved","changes_requested","commented","me","requested"].map(|key|{
        let query = match key { "all" => q.to_owned(), "me" => format!("{q} reviewed-by:@me"), "requested" => format!("{q} review-requested:@me"), _=>format!("{q} review:{key}") };
        (key,query.trim().to_owned(),key=="all")
    });
    let search = list_search::Search{
        review_q:&review_q,
        q,sort:if filtered{"comments"}else{"newest"},state,counts:&counts,state_q:&state_q,
        mine_q:Some(&mine),mine:terms.starts_with("author:@me"),has_previous:filtered,prev_before:None,comment_hits:&comment_hits,comment_marks:&comment_marks,
    };
    let pulls=[pr::Pull{reviews:None,id:42.try_into().unwrap(),author:"writer",created:1798167600,
        title:if ru {"Поддержать поиск по задачам и обсуждениям"} else {"Search issues and discussions"},
        source:"feature/work",target:"main",state:pr::State::Open,draft:false,body:description,comment_count:23}];
    let comments=[pr::Comment{number:23.try_into().unwrap(),author:"writer",created:1798167840,body:reply}];
    let changes=[pr::Change{path:"src/file.rs",state:pr::ChangeState::Modified,
        diff:pr::Diff::Text("@@ -1 +1 @@\n-old <a>\n+new <b>\n"),executable:None}];
    let all_actions=pr::Actions{create:true,merge:true,close:true,comment:true};
    let dense;
    let file=match args[1].as_str(){
        "code-file"=>Some(FILE),
        "code-dense"=>{
            dense=("&".repeat(31)+"\n").repeat(4096);
            Some(dense.as_str())
        }
        _=>None,
    };
    let html=match args[1].as_str() {
        "login"=>login(l,None),
        "new-password"=>password_reset(l,"owner","synthetic",None),
        "new-password-error"=>password_reset(l,"owner","synthetic",Some(ResetError::Mismatch)),
        "login-error"=>login(l,Some(Notice{text:"Login <failed> & retry.",russian_fallback:false})),
        "repos"=>repositories(c,&shown,true).unwrap(),
        "repos-search"=>repositories(Chrome{query:"<field>",..c},&shown[..1],true).unwrap(),
        "accounts"=>accounts(c,&accounts_fixture).unwrap(),
        "member-accounts"|"member-access"|"member-empty"=>{
            let person=Account{name:"member_with_a_long_handle.123456",role:Role::Reader};
            let users=[owner,writer,person,reader];
            let grants=[RepositoryGrant{user:writer,grant:Grant::Viewer},RepositoryGrant{user:person,grant:Grant::Contributor}];
            let create="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
            let role="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
            if args[1]=="member-accounts"{
                members::accounts(c,&users,Some(members::AccountForms{repo:shown[0],create,role,page:1})).unwrap()
            }else{
                let empty=args[1]=="member-empty";
                members::repository_access(c,repo,if empty{&users[..1]}else{&users},if empty{&[]}else{&grants},
                    Some(members::AccessForms{nonce:create,page:1})).unwrap()
            }
        },
        "repo-settings"=>repository_access(c,RepoChrome{slug:shown[0],active:RepoTab::Settings,features:RepoFeatures{admin:true,..RepoFeatures::default()},
             detail:false,branch:None},&accounts_fixture,
             &[RepositoryGrant{user:writer,grant:Grant::Viewer},RepositoryGrant{user:reader,grant:Grant::Contributor}]).unwrap(),
        "tokens"|"tokens-issued"|"tokens-scoped"=>tokens(c,&[Pat{id:PatId::from_store(args.get(2).map_or("Abcdefgh-ijkl_mnopqrsA",String::as_str)).unwrap(),label:"Tool <A> & CI",slug:shown[0],scope:Scope::Read,expires_at:args.get(3).map_or(4102444800,|x|x.parse().unwrap())}],
               if args[1]=="tokens-scoped"{&shown[..1]}else{&shown}, 0, (args[1]=="tokens-issued").then_some(IssuedPat("fixture<&>"))),
        "pull-files"|"pull-files-old"|"pull-line"|"pull-line-merged"|"pull-commits"|"pull-lost"|"pull-update"|"pull-incoming"|"pull-range"|"pull-since"|
        "pull-line-resolved"|"pull-line-reader"|"pull-line-starter"|
        "branch-compare"|"branch-tips"|"branch-single"|"branch-moved"|"branch-unrelated"|"branch-long"|"branch-binary"|"branch-equal"|"branch-new"|"branch-restored"|"branch-draft"|"branch-existing"=>{
            use compare::{Branch,Fork,Mode,Review,State};
            let text=|ru,en|if l==Locale::Ru{ru}else{en};
            let oid=|s|code::Oid::from_git(s).unwrap();
            let a=oid("dd62a9a332840222b015d98a27925d5719c371e0");
            let b=oid("8cec33b63d7bf2d2579dcdc19fd75d61ab451ab7");
            let fork=oid("3ef2ac31499801d78c89b9c9bcb4332de77cdedb");
            let old=oid("1b60d425307aabb0ff5469073f3cb870f33593fd");
            let long="feature/preview-measurements-and-plunge-depth-for-the-selected-part/feature-attributes";
            let branch=if matches!(view,"branch-long"|"pull-update"|"pull-incoming"|"pull-range"){long}else{"feature/work"};
            let refs=["main",branch,"maintenance/rc2"];
            let base=Branch{name:"main",tip:b};
            let head=Branch{name:branch,tip:if view=="branch-equal"{b}else{a}};
            let commits=[
                (code::Commit{oid:a,subject:text("Показывать размеры детали в отчёте","Show part dimensions in the report")},true),
                (code::Commit{oid:old,subject:text("Добавить проверку размеров в миллиметрах","Check dimensions in millimetres")},true),
            ];
            let m=Some(0o100644);
            let files=[
                commit::Change{path:"src/report.rs",before:m,after:m},
                commit::Change{path:"assets/part.png",before:None,after:m},
                commit::Change{path:"tests/old_report.rs",before:m,after:None},
            ];
            let binary=matches!(view,"branch-binary"|"pull-files-old");
            let unrelated=view=="branch-unrelated";
            let equal=view=="branch-equal";
            let direct=view=="branch-tips";
            let before=if direct {"fn format_size(part: &Part) -> String {\n    part.label.clone()\n}\n"}else{
                "fn format_size(part: &Part) -> String {\n    format!(\"{}\", part.width)\n}\n"
            };
            let after="fn format_size(part: &Part) -> String {\n    let (w, h) = (part.width, part.height);\n    format!(\"{w} × {h} mm\")\n}\n\n#[test]\nfn dimensions_include_units() {\n    let part = Part::new(120, 45);\n    assert_eq!(format_size(&part), \"120 × 45 mm\");\n}\n";
            let review=Review{
                merge:match view{
                    "branch-compare"|"branch-tips"|"branch-new"=>Some(compare::MergeCheck::Clean),
                    "branch-restored"|"branch-existing"=>Some(compare::MergeCheck::Conflicts(2)),
                    "branch-long"=>Some(compare::MergeCheck::Unsupported),
                    _=>None,
                },
                pull:match view{
                    "branch-new"=>compare::Pull::Compose(None),
                    "branch-restored"=>compare::Pull::Compose(Some(compare::Draft{source:branch,target:"main",
                        title:text("Добавить размеры детали","Add part dimensions"),body:"\n<details> & </textarea> review",draft:false})),
                    "branch-existing"=>compare::Pull::Existing(17),
                    _=>compare::Pull::New
                },
                base,head,mode:if direct{Mode::Tips}else{Mode::Changes},
                fork:if unrelated{Fork::Unrelated}else{Fork::Unique(if equal{b}else{fork})},
                ahead:if equal{0}else{2},behind:if equal{0}else{1},commits:if equal{&[]}else{&commits},
                files:if unrelated{None}else if equal{Some(&[])}else{Some(&files)},
                selected:usize::from(binary),
                patch:if equal||unrelated{None}else if binary{Some(commit::Patch::Binary)}
                    else{Some(commit::Patch::Text{before,after})},
            };
            if view.starts_with("pull-"){
                let tab=if view=="pull-commits"{pr::ReviewTab::Commits}else{pr::ReviewTab::Files};
                let merged=binary||view=="pull-line-merged";
                let resolved=view=="pull-line-resolved";
                let pull=pr::Pull{source:branch,state:if merged{pr::State::Merged}else{pr::State::Open},
                    comment_count:if resolved{24}else{23},..pulls[0]};
                let selected=match view{
                    "pull-line"|"pull-line-resolved"|"pull-line-reader"=>pr::Line::parse("file=1&line=R3"),
                    "pull-line-merged"|"pull-line-starter"=>pr::Line::parse("file=1&line=L2"),
                    _=>None,
                };
                let mut replies=vec![
                    pr::Comment{number:2.try_into().unwrap(),author:"reader",created:1798167800,
                        body:"[src/report.rs:-2](/r/field-work/pulls/42/files?file=1&line=L2#L2)\n\nWidth only <old>"},
                    pr::Comment{number:23.try_into().unwrap(),author:"writer",created:1798167840,
                        body:if ru {"[src/report.rs:+3](/r/field-work/pulls/42/files?file=1&line=R3#R3)\n\nДля размеров в дюймах единицы измерения тоже изменятся?"}
                        else {"[src/report.rs:+3](/r/field-work/pulls/42/files?file=1&line=R3#R3)\n\nWill the unit change for dimensions in inches?"}}
                ];
                let event;
                if resolved{
                    let prefix=selected.unwrap().checked_prefix(repo.slug,pull.id,"src/report.rs",review.patch.unwrap()).unwrap();
                    event=pr::thread_event(&prefix,pr::ThreadAction::Resolve,23);
                    replies.push(pr::Comment{number:24.try_into().unwrap(),author:"owner",created:1798167900,body:&event});
                }
                let mut viewed=[0u8;32];
                viewed[0]=match view{"pull-line"=>0b101,"pull-line-merged"=>0b111,_=>0};
                let lines=pr::ReviewLines{can_review:!merged,selected,comments:&replies,can_comment:!merged,can_manage:actor.role==Role::Owner,viewed};
                if view=="pull-incoming" {
                    let updates=[pr::Update{tip:b,source:false,kind:pr::UpdateKind::Push}];
                    let incoming=Review{base:head,head:base,ahead:1,behind:2,..review};
                    pr::versioned_revisions(c,repo,pull,pr::ReviewTab::Incoming,
                        pr::Reviewed::Available{review:incoming,head_current:true,lines},
                        pr::Versions{last_review:None,selected:Some(1),updates:&updates}).unwrap()
                }else if view=="pull-range"||view=="pull-since" {
                    let updates=[
                        pr::Update{tip:b,source:false,kind:pr::UpdateKind::Push},
                        pr::Update{tip:a,source:true,kind:pr::UpdateKind::Push},
                    ];
                    let versions=pr::Versions{last_review:Some(0),selected:Some(2),updates:&updates};
                    if view=="pull-range" {
                        let span=Review{base:Branch{name:branch,tip:old},fork:Fork::Unique(old),behind:0,ahead:1,..review};
                        pr::versioned_revisions(c,repo,pull,pr::ReviewTab::Range{start:0,source:true},
                            pr::Reviewed::Available{review:span,head_current:true,lines},versions).unwrap()
                    }else{
                        let pull=pr::Pull{comment_count:2,author:"writer",..pull};
                        let previous=pr::ReviewPin::new(0,old.as_str(),fork.as_str()).unwrap();
                        let prior=pr::review_body(previous,pr::ReviewKind::Changes,"Please verify dimensions").unwrap();
                        let requested=pr::ReviewRequest::new("owner",false).unwrap().body();
                        let comments=[
                            pr::Comment{number:1.try_into().unwrap(),author:"owner",created:1798167800,body:&prior},
                            pr::Comment{number:2.try_into().unwrap(),author:"writer",created:1798167810,body:&requested},
                        ];
                        let lines=pr::ReviewLines{comments:&comments,..lines};
                        pr::versioned_revisions(c,repo,pull,pr::ReviewTab::Files,
                            pr::Reviewed::Available{review,head_current:true,lines},versions).unwrap()
                    }
                }else if view=="pull-update" {
                    let updates=[pr::Update{tip:b,source:false,kind:pr::UpdateKind::Push},pr::Update{tip:a,source:true,kind:pr::UpdateKind::Resolution}];
                    let delta=Review{base:Branch{name:branch,tip:old},fork:Fork::Unique(old),behind:0,ahead:1,..review};
                    pr::versioned_revisions(c,repo,pull,pr::ReviewTab::Update,
                        pr::Reviewed::Available{review:delta,head_current:true,lines},
                        pr::Versions{last_review:None,selected:Some(2),updates:&updates}).unwrap()
                }else{
                    let detail=if view=="pull-lost"{pr::Reviewed::Missing}else{pr::Reviewed::Available{review,head_current:!binary,lines}};
                    pr::revisions(c,repo,pull,tab,detail).unwrap()
                }
            }else{
            let state=match view{
                "branch-single"=>State::Single{branch:base,can_push:true},
                "branch-moved"=>State::Moved,
                "branch-draft"=>State::Draft(compare::Draft{source:branch,target:"main",
                    title:text("Добавить размеры детали","Add part dimensions"),body:"<details> & </textarea> review",draft:false}),
                _=>State::Compared{branches:&refs,review},
            };
            compare::render(c,repo,state).unwrap()
            }
        }
        "search-results"|"search-stale"|"search-path"=>{
            let by_path=args[1]=="search-path";
            let stale=args[1]=="search-stale";
            let hits=[search::Hit{path:"src/часть.rs",line:(!by_path).then_some(2),
                snippet:(!by_path).then_some(("    let x = \"","<a>","\";"))}];
            let results=search::Results{hits:&hits,stop:by_path.then_some("entries"),entries:8,
                text_files:if by_path{0}else{4},binary:if by_path{0}else{1},lfs:0,oversized:0,path_encoding:0};
            search::render(c,search::Search{repo,branches:&branches,branch:"feature/work",
                tip:Some(if stale{dst}else{src}),path:"src",query:if by_path{"часть"}else{"<a>"},
                by_path,stale,results:(!stale).then_some(results)}).unwrap()
        }
        "file-history"|"file-version"|"file-version-binary"|"file-history-empty"|
        "file-blame"|"file-blame-long"|"file-blame-limit"|
        "file-compare"|"file-compare-binary"|"file-compare-same"|"file-compare-reverse"=>{
            use file_history::{Blame,Change,Content,History,Origin,Snapshot};
            let binary=matches!(args[1].as_str(),"file-version-binary"|"file-compare-binary");
            let empty=args[1]=="file-history-empty";
            let text=|ru,en|if l==Locale::Ru{ru}else{en};
            let regular=Some(0o100644);
            let old=code::Oid::from_git("3333333333333333333333333333333333333333").unwrap();
            let removed=code::Oid::from_git("4444444444444444444444444444444444444444").unwrap();
            let created=code::Oid::from_git("5555555555555555555555555555555555555555").unwrap();
            let versions=[
                Change{commit:code::Commit{oid:src,subject:text("Обновить вывод деталей в консоли","Update part details in the console")},before:regular,after:regular},
                Change{commit:code::Commit{oid:dst,subject:text("Добавить обозначение детали в отчёт","Include the part number in the report")},before:regular,after:regular},
                Change{commit:code::Commit{oid:old,subject:text("Вернуть модуль расчёта размеров","Restore the dimensions module")},before:None,after:regular},
                Change{commit:code::Commit{oid:removed,subject:text("Удалить старую реализацию","Remove the old implementation")},before:regular,after:None},
                Change{commit:code::Commit{oid:created,subject:text("Добавить описание детали","Add a part description")},before:None,after:regular},
            ];
            let images=[
                Change{commit:code::Commit{oid:src,subject:text("Уточнить эскиз","Refine the sketch")},before:regular,after:regular},
                Change{commit:code::Commit{oid:dst,subject:text("Добавить эскиз","Add a sketch")},before:None,after:regular},
            ];
            let updated = concat!(
                "fn main() {\n",
                "    let name = \"<a>\";\n",
                "    let dimensions = (24, 16);\n",
                "\n",
                "    // Кириллица и & в тексте\n",
                "    println!(\"{name}: {} × {} mm\", dimensions.0, dimensions.1);\n",
                "    // A long line checks horizontal scrolling without moving the gutter on a narrow device.\n",
                "}\n",
            );
            let text_file=|oid,content|Some(Snapshot{oid,mode:0o100644,content:Content::Text(content)});
            let image=|oid|Some(Snapshot{oid,mode:0o100644,content:Content::Binary});
            let base=match args[1].as_str(){
                "file-compare"|"file-compare-same"=>text_file(dst,FILE),
                "file-compare-reverse"=>text_file(src,updated),
                "file-compare-binary"=>image(dst),
                _=>None,
            };
            let long=FILE.repeat(17);
            let origin=|oid,line|Some(Origin{oid,line});
            let blame=match args[1].as_str(){
                "file-blame"=>Some(Blame{start:1,lines:Some(vec![
                    origin(old,1),origin(dst,2),origin(dst,3),origin(dst,4),
                    origin(src,5),origin(src,6),origin(old,4),
                ])}),
                "file-blame-long"=>Some(Blame{start:101,lines:Some(
                    (1..=long.lines().count()).map(|n|if n<106{None}else{origin(dst,n)}).collect()
                )}),
                "file-blame-limit"=>Some(Blame{start:1,lines:None}),
                _=>None,
            };
            let snapshot=match args[1].as_str(){
                "file-blame"|"file-blame-limit"=>text_file(src,FILE),
                "file-blame-long"=>text_file(src,&long),
                "file-version"|"file-compare-reverse"|"file-compare-same"=>text_file(dst,FILE),
                "file-compare"=>text_file(src,updated),
                "file-compare-binary"=>image(src),
                "file-version-binary"=>Some(Snapshot{oid:dst,mode:0o100644,content:Content::Binary}),
                _=>None,
            };
            file_history::render(c,History{repo,branch:"feature/work",tip:src,
                path:if binary{"static/preview.png"}else{"src/часть.rs"},
                changes:if empty{&[]}else if args[1]=="file-version-binary"{&images[1..]}else if binary{&images}else{&versions},
                at_tip:true,limited:!binary,base,snapshot,blame}).unwrap()
        }
        "commit-diff"|"commit-binary"|"commit-root"|"commit-empty"|"commit-context"=>{
            let paths=[
                commit::Change{path:"src/часть.rs",before:Some(0o100644),after:Some(0o100644)},
                commit::Change{path:"static/preview.png",before:None,after:Some(0o100644)},
                commit::Change{path:"tests/old_case.rs",before:Some(0o100644),after:None},
            ];
            let first=[commit::Change{path:"src/часть.rs",before:None,after:Some(0o100644)}];
            let root=args[1]=="commit-root";
            let empty=args[1]=="commit-empty";
            let binary=args[1]=="commit-binary";
            let before="fn main() {\n    let x = \"old\";\n\n    println!(\"{}\", x);\n}\n";
            let patch=if empty{None}else if binary{Some(commit::Patch::Binary)}
                else if view=="commit-context"{Some(commit::Patch::Text{
                    before:"width = 80\n2\n3\n4\nконтекст <&>\n6\n7\n8\n9\n10\n11\nheight = 40\n",
                    after:"width = 82\nradius = 4\n2\n3\n4\nконтекст <&>\n6\n7\n8\n9\n10\n11\nheight = 45\n"
                })}
                else{Some(commit::Patch::Text{before:if root{""}else{before},after:FILE})};
            let subject=if root{"Initial files"}else if empty{"Start review"}else if l==Locale::Ru {
                "Обновить вывод деталей в консоли"
            }else{"Update part details in the console"};
            commit::render(c,commit::Review{repo,branch:"feature/work",tip:src,
                commit:code::Commit{oid:if root{dst}else{src},subject},
                parent:(!root).then_some(dst),parent_visible:!root,other_parents:&[],description:"",
                files:if empty{&[]}else if root{&first}else{&paths},selected:usize::from(binary),patch
            }).unwrap()
        }
        "code-tree"|"code-file"|"code-dense"|"code-markdown"=>code::render(c,code::Code{
            repo,permission:code::Permission::Owner,branch:"feature/work",branches:&branches,
            path:if file.is_some(){"src/часть.rs"}else{""},
            node:if let Some(source)=file{code::Node::Text(source)}else{code::Node::Tree{entries:&catalog,omitted:false}},
            commits:&history,tip:Some(src),readme:if args[1]=="code-markdown"{
               code::ReadmeStatus::Existing(code::Readme{path:"README.md",preview:code::Node::Text(
                 "# Summary\r\n\r\nA **strong** `inline` *em* _hint_ __bold__ [local](https://bad.invalid) ![alt](https://bad.invalid).\r\n\r\n- item\r\n  2. nested\r\n  - item\r\n\r\n> a\r\n> > b\r\n\r\n~~~ code\r\n<svg>text</svg>\r\n~~~\r\n\r\n---\r\n[safe]: javascript:bad\r\n")})
            }else{code::ReadmeStatus::Existing(code::Readme{path:"README",preview:code::Node::Text("Read <me>")})},
            tags:Some(&tags),actions:code::Actions{named_branches:true,delete_branch:true,lfs:true,archive:true,commit_details:true},canonical_origin:Some("https://repo.example.invalid"),
        }).unwrap(),
        "pull-list"|"pull-filtered"=>pr::list(c,pr::PullList{repo,search,permission:code::Permission::Owner,branches:&branches,pulls:&pulls,
            before:filtered.then(||42.try_into().unwrap()),truncated:filtered,actions:all_actions}).unwrap(),
        "resolve-edit"|"resolve-invalid"|"resolve-preview"|"resolve-stale"=>{
            use pr::resolve::{Choice,Chunk,Editor,File,Stage};
            let ancestor=code::Oid::from_git("3333333333333333333333333333333333333333").unwrap();
            let tree=code::Oid::from_git("4444444444444444444444444444444444444444").unwrap();
            let title="тесты/длинное-имя-файла-с-разными-вариантами-содержимого-<03>&04.md";
            let chunks=[Chunk::Common("# Размеры\n"),Chunk::Conflict{source:"width = 4\n",target:"width = 3\n"},
                Chunk::Common("# Длина\n"),Chunk::Conflict{source:"",target:"length = 1"}];
            let line="line".repeat(90);
            let extra=[Chunk::Conflict{source:&line,target:"base\n"}];
            let files=[File{path:"spec.txt",chunks:&chunks},File{path:title,chunks:&extra}];
            let text="\nvalue = \"</textarea> & 5\"\n";
            let choices=[Choice{mode:"manual",text},Choice{mode:"target",text:""},Choice{mode:"both",text:""}];
            let results=[format!("# Размеры\n{text}# Длина\nlength = 1"),format!("{line}\nbase\n")];
            let stage=match args[1].as_str(){
                "resolve-preview"=>Stage::Preview{tree,results:&results},
                "resolve-stale"=>Stage::Stale,"resolve-invalid"=>Stage::Invalid(pr::resolve::Problem::Block(1)),_=>Stage::Edit,
            };
            let pull=pr::Pull{source:"feature/really-long-branch-name-that-needs-more-space-on-narrow-screens",..pulls[0]};
            pr::resolve::render(c,repo,pull,Editor{revision:None,source:src,target:dst,ancestor,files:&files,
                choices:if args[1]=="resolve-edit"{&[]}else{&choices},stage}).unwrap()
        },
        "pull-resolvable"|"pull-resolved"|"pull-synced"=>{
            let synced=args[1]=="pull-synced";
            let ready=synced || args[1]=="pull-resolved";
            let base=code::Oid::from_git("3333333333333333333333333333333333333333").unwrap();
            let result=code::Oid::from_git("5555555555555555555555555555555555555555").unwrap();
            let updates=[pr::Update{tip:result,source:true,kind:pr::UpdateKind::BranchUpdate}];
            let paths=[pr::Conflict{path:"spec.txt",reason:Some(pr::ConflictReason::Overlap),comparison_file:Some(0)}];
            let comparison=pr::Compare{
                status:if ready{pr::Merge::FastForward}else{pr::Merge::Conflicted},
                current_source:Some(if ready{result}else{src}),current_target:Some(dst),merge_base:Some(if ready{dst}else{base}),
                ahead:Some(2),behind:Some(if ready{0}else{1}),resolution:(ready&&!synced).then_some(result),
                versions:if synced{pr::Versions{last_review:None,selected:Some(1),updates:&updates}}else{Default::default()},
                can_resolve:!ready,conflicts:if ready{&[]}else{&paths},..Default::default()
            };
            pr::review(c,pr::PullDetail{repo,permission:code::Permission::Owner,
                pull:pr::Pull{comment_count:0,..pulls[0]},source_oid:Some(if synced{result}else{src}),target_oid:Some(dst),
                merged_oid:None,merged_by:None,description,publication:pr::Publication::None,comparison,
                comments:&[],comments_truncated:false,after:None,actions:pr::Actions{comment:true,close:true,merge:true,..Default::default()}}).unwrap()
        },
        "pull-three-way"|"pull-conflicts"|"pull-merge-limited"|"pull-commit-result"|"pull-refresh"|"pull-updated"=>{
            let done=args[1]=="pull-commit-result";
            let conflict=args[1]=="pull-conflicts";
            let limited=args[1]=="pull-merge-limited";
            let ancestor=code::Oid::from_git("3333333333333333333333333333333333333333").unwrap();
            let tree=code::Oid::from_git("4444444444444444444444444444444444444444").unwrap();
            let result=code::Oid::from_git("5555555555555555555555555555555555555555").unwrap();
            let paths=[
                pr::Conflict{path:"src/поиск.rs",reason:Some(pr::ConflictReason::Overlap),comparison_file:Some(1)},
                pr::Conflict{path:"tests/fixture <file> & data",reason:Some(pr::ConflictReason::ModifyDelete),comparison_file:Some(2)},
                pr::Conflict{path:"assets/preview.png",reason:Some(pr::ConflictReason::Binary),comparison_file:Some(0)},
            ];
            let refresh=view=="pull-refresh";
            let updates=[pr::Update{tip:dst,source:false,kind:pr::UpdateKind::Push},pr::Update{tip:src,source:true,kind:pr::UpdateKind::Push}];
            let comparison=pr::Compare{
                versions:if refresh||view=="pull-updated" {
                    pr::Versions{last_review:None,selected:(!refresh).then_some(2),updates:&updates}
                }else{pr::Versions::default()},
                status:if refresh{pr::Merge::Stale}else if limited{pr::Merge::Unsupported}else if conflict{pr::Merge::Conflicted}else{pr::Merge::ThreeWay},
                limitation:limited.then_some(pr::Conflict{path:"config/<data> & options.ini",reason:Some(pr::ConflictReason::Ambiguous),comparison_file:None}),
                current_source:Some(src),current_target:Some(dst),merge_base:Some(ancestor),ahead:Some(2),behind:Some(1),
                merge_tree:(!conflict&&!limited).then_some(tree),conflicts:if conflict{&paths}else{&[]},..Default::default()
            };
            pr::review(c,pr::PullDetail{repo,permission:code::Permission::Owner,
                pull:pr::Pull{comment_count:0,state:if done{pr::State::Merged}else{pr::State::Open},..pulls[0]},
                source_oid:Some(if refresh{ancestor}else{src}),target_oid:Some(dst),merged_oid:done.then_some(result),merged_by:done.then_some("reviewer"),
                description,publication:pr::Publication::None,
                comparison:if done{pr::Compare{result_tip:Some(result),..Default::default()}}else{comparison},
                comments:&[],comments_truncated:false,after:None,actions:pr::Actions{comment:true,close:true,merge:true,..Default::default()}}).unwrap()
        },
        "pull-draft-recovery"=>pr::review_recovery(c,repo,pulls[0],Some(2),pr::ReviewFailure::Changed,
            "\nChange <code> & retest.\n</textarea> End.").unwrap(),
        "pull-verdict"|"pull-verdict-author"|"pull-verdict-past"=>{
            let own=args[1]=="pull-verdict-author";
            let past=args[1]=="pull-verdict-past";
            let pull=pr::Pull{comment_count:3,author:if own{"owner"}else{"writer"},..pulls[0]};
            let pin=pr::ReviewPin::new(0,src.as_str(),dst.as_str()).unwrap();
            let person="someone-with-a-long-handle-12345";
            let approved=pr::review_body(pin,pr::ReviewKind::Approve,"").unwrap();
            let changes=pr::review_body(pin,pr::ReviewKind::Changes,"Change **<revision>** & retest.").unwrap();
            let requested=pr::ReviewRequest::new(person,false).unwrap().body();
            let comments=[
                pr::Comment{number:1.try_into().unwrap(),author:if own{"writer"}else{"owner"},created:1798167800,body:&approved},
                pr::Comment{number:2.try_into().unwrap(),author:"reader",created:1798167810,body:&changes},
                pr::Comment{number:3.try_into().unwrap(),author:"owner",created:1798167820,body:&requested},
            ];
            let summary=pr::ReviewSummary::new(pull.author,Some(pin),&comments);
            let candidates=["owner","writer","reader",person,"contributor"].map(str::to_owned);
            let next=code::Oid::from_git("3333333333333333333333333333333333333333").unwrap();
            let updates=[pr::Update{tip:next,source:true,kind:pr::UpdateKind::Push}];
            let comparison=pr::Compare{
                versions:if past{pr::Versions{last_review:None,selected:None,updates:&updates}}else{Default::default()},
                status:if past{pr::Merge::Stale}else{pr::Merge::FastForward},
                current_source:Some(if past{next}else{src}),current_target:Some(dst),merge_base:Some(dst),
                reviews:Some(&summary),reviewers:&candidates,ahead:Some(1),behind:Some(0),..Default::default()
            };
            pr::review(c,pr::PullDetail{repo,permission:code::Permission::Owner,pull,source_oid:Some(src),target_oid:Some(dst),
                merged_oid:None,merged_by:None,description,publication:pr::Publication::None,comparison,
                comments:&comments,comments_truncated:false,after:None,actions:pr::Actions{comment:true,..Default::default()}}).unwrap()
        },
        "pull-review"|"pull-merged"|"pull-moved"=>pr::review(c,pr::PullDetail{repo,permission:code::Permission::Owner,
            pull:pr::Pull{comment_count:0,state:if args[1]=="pull-merged"{pr::State::Merged}else{pr::State::Open},..pulls[0]},
            source_oid:Some(src),target_oid:Some(dst),merged_oid:(args[1]=="pull-merged").then_some(src),
            merged_by:(args[1]=="pull-merged").then_some("reviewer"),
            description,publication:pr::Publication::None,
            comparison:if args[1]=="pull-merged"{pr::Compare::default()}else{pr::Compare{
                status:pr::Merge::FastForward,current_source:Some(if args[1]=="pull-moved"{dst}else{src}),current_target:Some(dst),
                merge_conflict:args[1]=="pull-moved",
                merge_base:Some(dst),ahead:Some(1),behind:Some(0),..pr::Compare::default()}},
            comments:&[],comments_truncated:false,after:None,actions:pr::Actions{comment:true,close:true,merge:true,..Default::default()}}).unwrap(),
        "pull-detail"|"pull-stale"=>pr::detail(c,pr::PullDetail{repo,permission:code::Permission::Owner,pull:pulls[0],
            source_oid:Some(src),target_oid:Some(dst),merged_oid:None,merged_by:None,description,publication:pr::Publication::None,
            comparison:pr::Compare{status:pr::Merge::Ready,current_source:Some(if args[1]=="pull-stale"{dst}else{src}),current_target:Some(dst),
                merge_base:Some(dst),ahead:Some(1),behind:Some(0),commits:&history,changes:Some(&changes),..pr::Compare::default()},
            comments:&comments,comments_truncated:false,after:None,actions:all_actions}).unwrap(),
        "issue-list"|"issue-detail"|"issue-filtered"|"issue-no-results"=>{
          let row=issue::Issue{number:42.try_into().unwrap(),title:if ru{"Сохранять фильтры при переходе между страницами"}else{"Keep filters when changing pages"},
              author:"owner",created:1798167600,status:issue::State::Open,comment_count:23,body:description};
          let rows=[
              row,
              issue::Issue{number:41.try_into().unwrap(),title:if ru{"Выбор ветки на узком экране"}else{"Branch picker on narrow screens"},
                  author:"writer",created:1798052212,status:issue::State::Closed,comment_count:3,body:"- [x] Fix\n- [x] Check",..row},
              issue::Issue{number:40.try_into().unwrap(),title:if ru{"Показывать различия между версиями файла"}else{"Show changes between file versions"},
                  author:"writer",created:1798036618,comment_count:0,body:"",..row},
              issue::Issue{number:39.try_into().unwrap(),title:if ru{"Добавить подсказки для поиска по коду"}else{"Add code search shortcuts"},
                  created:1797898612,comment_count:5,body:"- [ ] Search\n- [ ] Docs",..row},
          ];
          let actions=issue::Actions{create:true,close:true,reopen:true,comment:true,..Default::default()};
          let comments=[issue::Comment{number:23.try_into().unwrap(),author:"writer",created:1798167840,body:reply,mentioned:Some("agent-a")}];
          let mentions=[collab_view::Mention{id:"Agent_0123456789-abcdeX",alias:"agent-a",audience:collab_view::Audience::Mcp}];
          if view!="issue-detail"{issue::list(c,issue::List{repo,search,permission:code::Permission::Owner,
              issues:if missing{&[]}else if filtered{&rows[..1]}else{&rows},before:filtered.then(||42.try_into().unwrap()),actions}).unwrap()}
          else{issue::detail(c,issue::Detail{repo,permission:code::Permission::Owner,issue:row,body:description,closed:None,comments:&comments,after:None,mentions:&mentions,actions,edits:Default::default()}).unwrap()}
        },
        "discussion-list"|"discussion-detail"|"discussion-hidden"|"discussion-filtered"=>{
          let topic=discussion::Topic{number:42.try_into().unwrap(),category:"Q & A",kind:discussion::Kind::Qa,title:if view=="discussion-hidden"{"Use <parts> & tags"}else if ru{"Как поделиться результатом поиска?"}else{"How can I share a search?"},body:description,author:"owner",created:1798167600,locked:false,hidden:view=="discussion-hidden",accepted:Some(1.try_into().unwrap()),count:2};
          let cats=[discussion::Category{number:1.try_into().unwrap(),name:"Q & A",kind:discussion::Kind::Qa}];
          let replies=[discussion::Reply{number:1.try_into().unwrap(),parent:None,depth:0,author:"writer",body:reply,created:1798167840,hidden:false,mentioned:Some("agent-a")},
            discussion::Reply{number:2.try_into().unwrap(),parent:Some(1.try_into().unwrap()),depth:1,author:"",body:"must not leak",created:957182402,hidden:true,mentioned:None}];
          let mentions=[collab_view::Mention{id:"Agent_0123456789-abcdeX",alias:"agent-a",audience:collab_view::Audience::Mcp}];
          let actions=discussion::Actions{category:true,create:true,reply:true,nested_reply:true,answer:true,lock:true,hide_topic:true,hide_reply:true,audit:true,..Default::default()};
          if view=="discussion-list"||filtered{discussion::list(c,discussion::List{repo,search,permission:code::Permission::Owner,categories:&cats,topics:&[topic],selected:Some(1.try_into().unwrap()),before:filtered.then(||42.try_into().unwrap()),actions}).unwrap()}
          else{discussion::detail(c,discussion::Detail{repo,permission:code::Permission::Owner,topic,body:description,replies:&replies,after:None,mentions:&mentions,actions,edits:Default::default()}).unwrap()}
        },
        _=>panic!("unknown fixture"),
    };
    print!("{html}");
}
