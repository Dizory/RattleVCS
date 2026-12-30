// SPDX-License-Identifier: MIT
use super::*;

fn account(name: &str, access: u8) -> repo_facts::Actor {
    repo_facts::Actor {
        name: name.into(),
        access,
        role: match access {
            3 => ui::Role::Owner,
            2 => ui::Role::Writer,
            _ => ui::Role::Reader,
        },
        csrf: "x".repeat(43),
        visible: vec!["one".into(), "two".into()],
    }
}
fn ctx<'a>(db: &'a Db, a: &'a repo_facts::Actor, slug: &'a str, op: &'a str) -> Context<'a> {
    Context {
        db,
        slug,
        actor: a,
        op,
        repo: None,
        branches: &[],
        words: browser_discussion::Words { ru: false },
        now: 1890000000,
    }
}
fn fixture() -> Db {
    let db = store::test_db();
    for q in ["INSERT INTO main.repositories VALUES('one'),('two')",
        "INSERT INTO main.users VALUES('owner','owner',zeroblob(16),zeroblob(32),0),('sam','reader',zeroblob(16),zeroblob(32),0),('jane','writer',zeroblob(16),zeroblob(32),0)",
        "INSERT INTO main.repo_grants VALUES('one','sam','viewer'),('two','jane','contributor')",
        "INSERT INTO main.issues VALUES('one',1,'Fix <links>','Hello @sam','owner','open',1889999998,1889999998,NULL,NULL),
        ('two',1,'Unrelated','Other','owner','open',1889999998,1889999998,NULL,NULL),
        ('one',2,'Bug two','Done','owner','closed',1889999998,1889999998,'owner',1889999999)",
        "INSERT INTO main.forge_events VALUES(1,lower(hex(randomblob(16))),'one','issue.opened','owner','issue:1','{}',NULL,NULL,0,1889999998),
          (2,lower(hex(randomblob(16))),'two','issue.opened','owner','issue:1','{}',NULL,NULL,0,1889999999)"]{
        db.exec(q.as_bytes(),&[]).unwrap()
    }
    db
}
fn do_it(c: &Context, params: &str) -> Result<String> {
    c.db.control(b"SAVEPOINT attempt").unwrap();
    let result = c.apply(Fields::parse(params.as_bytes())?);
    if result.is_err() {
        c.db.control(b"ROLLBACK TO attempt").unwrap()
    }
    c.db.control(b"RELEASE attempt").unwrap();
    result
}

#[test]
fn owner_controls_the_checks_and_rules_require_current_versions(){
 let db=fixture();
 let a=account("owner",3);
 let jane=account("jane",2);
 let branches=vec![("main".to_owned(),"a".repeat(40))];
 let mut flow=ctx(&db,&a,"one","actions");
 flow.branches=&branches;
 let writer=ctx(&db,&jane,"one","actions");
 let mut rule=ctx(&db,&a,"one","rules");rule.branches=&branches;
 let create="action=define&name=Preflight&script=require+LICENSE%0D%0Ano-conflicts&trigger=*&enabled=1&id=0&version=0";
 assert_eq!(do_it(&writer,create),Err(Error::Denied));
 assert_eq!(do_it(&flow,&create.replace("require+LICENSE","run+shell")),Err(Error::Invalid));
 do_it(&flow,create).unwrap();
 assert!(page(&flow,"").contains("Preflight"));
 assert!(page(&flow,"edit=1").contains("require LICENSE"));
 assert!(!page(&ctx(&db,&a,"two","actions"),"").contains("Preflight"));
 let protect="action=protect&branch=main&version=0&workflow=1&approvals=1";
 assert_eq!(do_it(&rule,&protect.replace("workflow=1","workflow=2")),Err(Error::Invalid));
 do_it(&rule,protect).unwrap();
 assert!(page(&rule,"").contains("Preflight"));
 assert_eq!(do_it(&rule,protect),Err(Error::Conflict));
 let disable=create.replace("enabled=1&id=0&version=0","enabled=0&id=1&version=1");
 assert_eq!(do_it(&flow,&disable),Err(Error::Conflict));
 do_it(&rule,"action=unprotect&branch=main&version=1").unwrap();
 do_it(&flow,&disable).unwrap();
 assert_eq!(do_it(&flow,&disable),Err(Error::Conflict));
 assert!(page(&flow,"").contains("Paused"));
}
fn page(c: &Context, params: &str) -> String {
    c.view(if params.is_empty() {
        Fields::default()
    } else {
        Fields::parse(params.as_bytes()).unwrap()
    })
    .unwrap()
    .1
}
#[test]
fn assignments_labels_milestones_and_filters_are_versioned_and_scoped() {
    let db = fixture();
    let owner = account("owner", 3);
    let read = account("sam", 1);
    let c = ctx(&db, &owner, "one", "projects");
    let other = ctx(&db, &owner, "two", "projects");
    let reader = ctx(&db, &read, "one", "projects");
    assert!(page(&c, "").contains("Fix &lt;links&gt;"));
    assert!(!page(&c, "").contains("Unrelated"));
    assert_eq!(
        do_it(&reader, "action=create-label&name=test&color=red"),
        Err(Error::Denied)
    );
    assert!(!page(&reader, "issue=1").contains("name=\"assignee\""));
    assert_eq!(
        do_it(&c, "action=create-milestone&name=Beta&due=2030-02-29"),
        Err(Error::Invalid)
    );
    do_it(&c, "action=create-milestone&name=Beta&due=2032-02-29").unwrap();
    do_it(&c, "action=create-label&name=Bug%3Csvg%3E&color=red").unwrap();
    assert_eq!(
        do_it(&c, "action=create-label&name=never&color=red&extra=bad"),
        Err(Error::Invalid)
    );
    assert!(!page(&c, "manage=1").contains("never"));
    assert_eq!(
        do_it(&other, "action=tag&label=1&issue=1&version=0"),
        Err(Error::Conflict)
    );
    do_it(&c, "action=tag&label=1&issue=1&version=0").unwrap();
    let assign = "action=ticket&assignee=sam&milestone=1&priority=1&issue=1&version=1";
    assert_eq!(
        do_it(&c, &assign.replace("sam", "jane")),
        Err(Error::Invalid)
    );
    do_it(&c, assign).unwrap();
    assert_eq!(do_it(&c, assign), Err(Error::Conflict));
    let filtered = page(&c, "assignee=sam&label=1&milestone=1&state=open&q=LINKS");
    assert!(
        filtered.contains("Bug&lt;svg&gt;")
            && filtered.contains("@sam")
            && filtered.contains("Beta")
    );
    assert!(!filtered.contains("Bug two"));
    assert!(page(&c, "manage=1").contains("0/1"));
    assert!(!page(&other, "manage=1").contains("Beta"));
    do_it(&c, "action=untag&label=1&issue=1&version=2").unwrap();
    assert!(!page(&c, "label=1").contains("Fix &lt;links&gt;"));
}

#[test]
fn named_boards_have_independent_columns_and_optimistic_moves() {
    let db = fixture();
    let owner = account("owner", 3);
    let c = ctx(&db, &owner, "one", "projects");
    let other = ctx(&db, &owner, "two", "projects");
    assert_eq!(
        do_it(&c, "action=create-project&name=Q1").unwrap(),
        "/r/one/projects?project=1"
    );
    assert_eq!(
        do_it(&c, "action=create-project&name=q1"),
        Err(Error::Conflict)
    );
    assert_eq!(
        do_it(&other, "action=move&project=1&issue=1&stage=2&version=0"),
        Err(Error::Missing)
    );
    do_it(&c, "action=add-stage&project=1&name=Verify").unwrap();
    do_it(
        &c,
        "action=rename-stage&project=1&stage=1&name=Requests&previous=%401",
    )
    .unwrap();
    let add = "action=move&project=1&issue=1&stage=5&version=0";
    do_it(&c, add).unwrap();
    assert_eq!(do_it(&c, add), Err(Error::Conflict));
    let board = page(&c, "project=1");
    assert!(
        board.contains("Requests") && board.contains("Verify") && board.contains("id=\"card-1\"")
    );
    assert!(!page(&c, "").contains("Requests"));
    do_it(&c, "action=remove&project=1&issue=1&version=1").unwrap();
    assert!(!page(&c, "project=1").contains("id=\"card-1\""));
    assert!(page(&c, "").contains("id=\"card-1\""));
}
#[test]
fn notification_read_cursors_do_not_cross_users_or_repos() {
    let db = fixture();
    let owner = account("owner", 3);
    let read = account("sam", 1);
    let c = ctx(&db, &read, "one", "notifications");
    let event = "Fix &lt;links&gt;";
    assert!(page(&c, "tab=mentions").contains(event));
    assert!(page(&c, "").contains(event));
    assert_eq!(
        do_it(&c, "action=read&origin=event&seq=2"),
        Err(Error::Missing)
    );
    do_it(&c, "action=save&origin=event&seq=1").unwrap();
    assert!(!page(&ctx(&db, &owner, "one", "notifications"), "tab=saved").contains(event));
    do_it(&c, "action=read-all&events=1&work=0").unwrap();
    assert!(page(&c, "tab=saved").contains(event));
    assert!(!page(&c, "").contains(event));
    do_it(&c, "action=unread&origin=event&seq=1").unwrap();
    assert!(page(&c, "").contains(event));
    do_it(&c, "action=watch&mode=off").unwrap();
    assert!(!page(&c, "").contains(event));
    do_it(&c, "action=watch&mode=participating").unwrap();
    assert!(page(&c, "").contains(event));
    assert!(!page(&c, "tab=all").contains("Unrelated"));
    let project = ctx(&db, &owner, "one", "projects");
    do_it(&project, "action=create-project&name=Build").unwrap();
    do_it(&c, "action=watch&mode=all").unwrap();
    do_it(&c, "action=read-all&events=1&work=0").unwrap();
    assert!(page(&c, "").contains("Build"));
    let stats = page(&ctx(&db, &owner, "one", "insights"), "days=7");
    assert!(stats.contains("Collaboration events <strong>2</strong>"));
    assert_eq!(stats.matches("<meter ").count(), 7);
}
#[test]
fn strict_wire_fields() {
    for raw in [
        "a=x&a=y",
        "a=%00",
        "a=%XX",
        "b=%ff",
        "x",
        "a=b&",
        "=1",
        "a=b+c&a=b",
    ] {
        assert_eq!(Fields::parse(raw.as_bytes()).unwrap_err(), Error::Invalid)
    }
    for n in ["-3", "+4", "0001", "4294967296", " 1", ""] {
        assert_eq!(number(n), Err(Error::Invalid))
    }
}

#[test]
fn publication_uses_an_exact_revision_and_hides_drafts() {
    let db = fixture();
    let owner = account("owner", 3);
    let read = account("sam", 1);
    let mut c = ctx(&db, &owner, "one", "releases");
    let reader = ctx(&db, &read, "one", "releases");
    let oid = "a".repeat(40);
    let refs = vec![("main".to_owned(), oid.clone())];
    c.branches = &refs;
    let create =
        format!("action=draft&title=Stable%20build&notes=%3Cnote%3E&tag=v1.0&pin={oid}%3Amain");
    assert_eq!(do_it(&reader, &create), Err(Error::Denied));
    assert_eq!(
        do_it(&c, &create.replace("v1.0", "v..1")),
        Err(Error::Invalid)
    );
    assert_eq!(
        do_it(&c, &create.replace(&oid, &"c".repeat(40))),
        Err(Error::Conflict)
    );
    assert_eq!(do_it(&c, &create).unwrap(), "/r/one/releases?edit=1");
    assert!(page(&c, "edit=1").contains("&lt;note&gt;"));
    assert!(!page(&reader, "").contains("Stable build"));
    assert!(matches!(
        release::export(&reader, Fields::parse(b"download=1").unwrap()),
        Err(Error::Missing)
    ));
    c.exec("INSERT INTO ws.packages VALUES(1,'one','rv','1','build/rv.zip','main',?1,'sha',5,'owner',1,0),(2,'two','other','1','a','main',?1,'sha',1,'owner',1,0)",&[T(&oid)]).unwrap();
    assert_eq!(
        do_it(&c, "action=attach&id=1&version=1&package=2"),
        Err(Error::Conflict)
    );
    do_it(&c, "action=attach&id=1&version=1&package=1").unwrap();
    let publish = "action=publish&channel=stable&id=1&version=2";
    assert_eq!(
        do_it(&c, &publish.replace("version=2", "version=1")),
        Err(Error::Conflict)
    );
    c.branches = &[];
    assert_eq!(do_it(&c, publish), Err(Error::Conflict));
    c.branches = &refs;
    do_it(&c, publish).unwrap();
    assert!(page(&reader, "").contains("Stable build"));
    assert!(page(&reader, "").contains("packages?download=1"));
    assert!(!page(&reader, "").contains("packages?download=2"));
    assert_eq!(
        do_it(&c, "action=discard&id=1&version=3"),
        Err(Error::Conflict)
    );
    let registry = ctx(&db, &owner, "one", "packages");
    assert_eq!(
        do_it(&registry, "action=withdraw&package=1&digest=sha"),
        Err(Error::Conflict)
    );
    assert!(
        matches!(release::export(&reader,Fields::parse(b"download=1").unwrap()),Ok(archive::Export::Zip{oid:o,..}) if o==oid)
    );
}
