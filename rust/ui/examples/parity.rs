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
    let actor=if args[1]=="tokens-scoped"{writer}else{owner};
    let session=Session{actor,csrf:Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap()};
    let c=Chrome{locale:l,session,visible_repos:&shown,query:"",notice:None};
    let accounts_fixture=[owner,writer,reader];
    let repo=RepoChrome{slug:shown[0],active:RepoTab::Code,features:RepoFeatures{admin:true,search:true,discussions:true,..RepoFeatures::default()},
             detail:false,branch:None};
    let src=code::Oid::from_git("1111111111111111111111111111111111111111").unwrap();
    let dst=code::Oid::from_git("2222222222222222222222222222222222222222").unwrap();
    let branches=["main","feature/work"];
    let catalog=[code::Entry{name:"src",path:"src",directory:true},code::Entry{name:"README",path:"README",directory:false},
        code::Entry{name:"LICENSE",path:"LICENSE",directory:false}];
    let history=[code::Commit{oid:src,subject:"Add <files> & test"}];
    let tags=[code::Tag{name:"v1",oid:src}];
    let pulls=[pr::Pull{id:42.try_into().unwrap(),author:"writer",created:957_182_400,title:"Use <parts> & tags",
        source:"feature/work",target:"main",state:pr::State::Open}];
    let comments=[pr::Comment{author:"writer",created:957_182_401,body:"<unsafe> & details"}];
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
        "login-error"=>login(l,Some(Notice{text:"Login <failed> & retry.",russian_fallback:false})),
        "repos"=>repositories(c,&shown,true).unwrap(),
        "repos-search"=>repositories(Chrome{query:"<field>",..c},&shown[..1],true).unwrap(),
        "accounts"=>accounts(c,&accounts_fixture).unwrap(),
        "repo-settings"=>repository_access(c,RepoChrome{slug:shown[0],active:RepoTab::Settings,features:RepoFeatures{admin:true,..RepoFeatures::default()},
             detail:false,branch:None},&accounts_fixture,
             &[RepositoryGrant{user:writer,grant:Grant::Viewer},RepositoryGrant{user:reader,grant:Grant::Contributor}]).unwrap(),
        "tokens"|"tokens-issued"|"tokens-scoped"=>tokens(c,&[Pat{id:PatId::from_store(args.get(2).map_or("Abcdefgh-ijkl_mnopqrsA",String::as_str)).unwrap(),label:"Tool <A> & CI",slug:shown[0],scope:Scope::Read,expires_at:args.get(3).map_or(4102444800,|x|x.parse().unwrap())}],
               if args[1]=="tokens-scoped"{&shown[..1]}else{&shown}, 0, (args[1]=="tokens-issued").then_some(IssuedPat("fixture<&>"))),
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
        "commit-diff"|"commit-binary"|"commit-root"|"commit-empty"=>{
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
                else{Some(commit::Patch::Text{before:if root{""}else{before},after:FILE})};
            let subject=if root{"Initial files"}else if empty{"Start review"}else if l==Locale::Ru {
                "Обновить вывод деталей в консоли"
            }else{"Update part details in the console"};
            commit::render(c,commit::Review{repo,branch:"feature/work",tip:src,
                commit:code::Commit{oid:if root{dst}else{src},subject},
                parent:(!root).then_some(dst),parent_visible:!root,merge:false,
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
            tags:Some(&tags),actions:code::Actions{named_branches:true,lfs:true,archive:true,commit_details:true},canonical_origin:Some("https://repo.example.invalid"),
        }).unwrap(),
        "pull-list"=>pr::list(c,pr::PullList{repo,permission:code::Permission::Owner,branches:&branches,pulls:&pulls,
            before:Some(42.try_into().unwrap()),truncated:true,actions:all_actions}).unwrap(),
        "pull-detail"|"pull-stale"=>pr::detail(c,pr::PullDetail{repo,permission:code::Permission::Owner,pull:pulls[0],
            source_oid:Some(src),target_oid:Some(dst),merged_oid:None,description:"Inspect <change>",publication:pr::Publication::None,
            comparison:pr::Compare{status:pr::Merge::Ready,current_source:Some(if args[1]=="pull-stale"{dst}else{src}),current_target:Some(dst),
                merge_base:Some(dst),ahead:Some(1),behind:Some(0),commits:&history,changes:Some(&changes),..pr::Compare::default()},
            comments:&comments,comments_truncated:false,after:None,actions:all_actions}).unwrap(),
        "issue-list"|"issue-detail"=>{
          let row=issue::Issue{number:42.try_into().unwrap(),title:"Use <parts> & tags",author:"writer",created:957182400,status:issue::State::Open,comment_count:1};
          let actions=issue::Actions{create:true,close:true,reopen:true,comment:true};
          let comments=[issue::Comment{number:1.try_into().unwrap(),author:"writer",created:957182401,body:"<unsafe> & details",mentioned:Some("agent-a")}];
          let mentions=[collab_view::Mention{id:"Agent_0123456789-abcdeX",alias:"agent-a",audience:collab_view::Audience::Mcp}];
          if args[1]=="issue-list"{issue::list(c,issue::List{repo,permission:code::Permission::Owner,issues:&[row],counts:Some((1,0)),before:Some(42.try_into().unwrap()),actions}).unwrap()}
          else{issue::detail(c,issue::Detail{repo,permission:code::Permission::Owner,issue:row,body:"Inspect <change>",closed:None,comments:&comments,after:None,mentions:&mentions,actions}).unwrap()}
        },
        "discussion-list"|"discussion-detail"|"discussion-hidden"=>{
          let topic=discussion::Topic{number:42.try_into().unwrap(),category:"Q & A",kind:discussion::Kind::Qa,title:"Use <parts> & tags",author:"writer",created:957182400,locked:false,hidden:args[1]=="discussion-hidden",accepted:Some(1.try_into().unwrap()),count:2};
          let cats=[discussion::Category{number:1.try_into().unwrap(),name:"Q & A",kind:discussion::Kind::Qa}];
          let replies=[discussion::Reply{number:1.try_into().unwrap(),parent:None,depth:0,author:"writer",body:"<unsafe> & details",created:957182401,hidden:false,mentioned:Some("agent-a")},
            discussion::Reply{number:2.try_into().unwrap(),parent:Some(1.try_into().unwrap()),depth:1,author:"",body:"must not leak",created:957182402,hidden:true,mentioned:None}];
          let mentions=[collab_view::Mention{id:"Agent_0123456789-abcdeX",alias:"agent-a",audience:collab_view::Audience::Mcp}];
          let actions=discussion::Actions{category:true,create:true,reply:true,nested_reply:true,answer:true,lock:true,hide_topic:true,hide_reply:true,audit:true};
          if args[1]=="discussion-list"{discussion::list(c,discussion::List{repo,permission:code::Permission::Owner,categories:&cats,topics:&[topic],selected:Some(1.try_into().unwrap()),before:Some(42.try_into().unwrap()),actions}).unwrap()}
          else{discussion::detail(c,discussion::Detail{repo,permission:code::Permission::Owner,topic,body:"Inspect <change>",replies:&replies,after:None,mentions:&mentions,actions}).unwrap()}
        },
        _=>panic!("unknown fixture"),
    };
    print!("{html}");
}
