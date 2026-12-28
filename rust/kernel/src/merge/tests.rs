// SPDX-License-Identifier: MIT
//! Real canonical objects in memory. Integration tests also compare accepted
//! trees, fetched commits and refusals against the stock Git executable.
use super::*;
use std::time::Duration;

#[derive(Default)]
struct Store(BTreeMap<Id, Vec<u8>>);
fn stop() -> Instant {
    Instant::now() + Duration::from_secs(3)
}
impl Store {
    fn object(&mut self, kind: u8, body: &[u8]) -> Id {
        let id = oid::digest_bytes(&canonical(kind, body).unwrap());
        self.0.insert(id, body.to_vec());
        id
    }
    fn blob(&mut self, data: &[u8]) -> Id {
        self.object(b'B', data)
    }
    // Supply entries in Git order; the kernel validates that order.
    fn tree(&mut self, entries: &[(&str, &str, Id)]) -> Id {
        let mut data = vec![];
        for &(name, mode, id) in entries {
            data.extend(format!("{mode} {name}\0").as_bytes());
            data.extend(id);
        }
        self.object(b'T', &data)
    }
    fn files(&mut self, entries: &[(&str, Id)]) -> Id {
        self.tree(
            &entries
                .iter()
                .map(|&(name, id)| (name, "100644", id))
                .collect::<Vec<_>>(),
        )
    }
    fn commit(&mut self, tree: Id, parents: &[Id], title: &str) -> Id {
        let mut body = format!("tree {}\n", hex(tree));
        for &id in parents {
            body.push_str(&format!("parent {}\n", hex(id)));
        }
        body.push_str(&format!(
            "author QA <a@b.c> 1 +0000\ncommitter QA <a@b.c> 1 +0000\n\n{title}\n"
        ));
        self.object(b'C', body.as_bytes())
    }
    fn run(&self, left: Id, right: Id) -> Result<Plan> {
        prepare(
            [left, right].into_iter(),
            left,
            right,
            |id, _| self.0.get(&id).cloned(),
            stop(),
        )
    }
    fn fork(&mut self, base: Id, left: Id, right: Id) -> Result<Plan> {
        let root = self.commit(base, &[], "base");
        let target = self.commit(left, &[root], "target");
        let source = self.commit(right, &[root], "source");
        self.run(target, source)
    }
}

#[test]
fn previous_side_is_the_unique_best_ancestor_and_order_is_preserved() {
    let mut store = Store::default();
    let empty = store.files(&[]);
    let root = store.commit(empty, &[], "root");
    let other = store.commit(empty, &[root], "other");
    let ancestor = store.commit(empty, &[root], "common");
    let left = store.commit(empty, &[other, ancestor], "earlier merge");
    let right = store.commit(empty, &[ancestor], "source");
    let plan = store.run(left, right).unwrap();
    assert_eq!(plan.ancestor, ancestor);
    assert_eq!(plan.tree, empty);
    assert!(plan.additions.is_empty());
    let result = plan
        .commit(
            "dev.name",
            42,
            "Объединить изменения",
            "Строка 1\n\nСтрока 2",
        )
        .unwrap();
    assert_eq!(result.additions.len(), 1);
    let expected=format!("tree {}\nparent {}\nparent {}\nauthor dev.name <dev.name@users.noreply.forge.local> 42 +0000\ncommitter dev.name <dev.name@users.noreply.forge.local> 42 +0000\n\nОбъединить изменения\n\nСтрока 1\n\nСтрока 2\n",hex(empty),hex(left),hex(right));
    let bytes = canonical(b'C', expected.as_bytes()).unwrap();
    assert_eq!(result.additions[&result.commit], bytes);
    assert_eq!(result.commit, oid::digest_bytes(&bytes));
    assert_ne!(
        store
            .run(right, left)
            .unwrap()
            .commit(
                "dev.name",
                42,
                "Объединить изменения",
                "Строка 1\n\nСтрока 2"
            )
            .unwrap()
            .commit,
        result.commit
    );
}

#[test]
fn never_guess_a_root_or_reinterpret_fast_forwards() {
    let mut store = Store::default();
    let t = store.files(&[]);
    let a = store.commit(t, &[], "a");
    let b = store.commit(t, &[], "b");
    let ab = store.commit(t, &[a, b], "ab");
    let ba = store.commit(t, &[b, a], "ba");
    for (x, y) in [(a, ab), (ba, b), (a, a)] {
        assert_eq!(store.run(x, y).unwrap_err(), Refusal::NotDiverged);
    }
    for (x, y) in [(a, b), (ab, ba)] {
        assert_eq!(store.run(x, y).unwrap_err(), Unsupported);
    }
    let side = store.commit(t, &[a], "side");
    assert_eq!(
        prepare(
            [ab, side].into_iter(),
            ab,
            side,
            |_, _| panic!("expired"),
            Instant::now()
        )
        .unwrap_err(),
        Unsupported
    );
    store.0.get_mut(&a).unwrap().extend(b"changed");
    assert_eq!(store.run(ab, side).unwrap_err(), Unsupported);
    store.0.remove(&a);
    assert_eq!(store.run(ab, side).unwrap_err(), Unsupported);
}

#[test]
fn message_bounds_are_applied_before_canonical_encoding() {
    let mut store = Store::default();
    let t = store.files(&[]);
    let approve = |s: &mut Store, actor: &str, ts: i64, title: &str, body: &str| {
        s.fork(t, t, t).unwrap().commit(actor, ts, title, body)
    };
    assert!(approve(
        &mut store,
        &"a".repeat(32),
        i64::MAX,
        &"🌲".repeat(128),
        &"🌲".repeat(256)
    )
    .is_some());
    for (actor, ts, title, description) in [
        ("", 1, "merge", ""),
        ("bad\nactor", 1, "merge", ""),
        ("qa", -1, "merge", ""),
        ("qa", 1, "subject\nsubject", ""),
        ("qa", 1, " ", ""),
        ("qa", 1, "ok", "bad\0body"),
    ] {
        assert!(approve(&mut store, actor, ts, title, description).is_none());
    }
    assert!(!valid_message(&"m".repeat(129), ""));
    assert!(!valid_message("title", &"x".repeat(257)));
}

#[test]
fn moves_follow_edits_and_rebuild_directory_order_and_executable_bits() {
    let mut store = Store::default();
    let file = store.blob(b"original");
    let edited = store.blob(b"edited");
    let extra = store.blob(b"new");
    let base = store.files(&[("a", file)]);
    let sub = store.tree(&[("new", "100755", file)]);
    let left = store.tree(&[("a.txt", "100644", extra), ("new", "40000", sub)]);
    let right = store.files(&[("a", edited), ("new.txt", extra)]);
    let revised = store.tree(&[("new", "100755", edited)]);
    let expected = store.tree(&[
        ("a.txt", "100644", extra),
        ("new.txt", "100644", extra),
        ("new", "40000", revised),
    ]);
    for (a, b) in [(left, right), (right, left)] {
        let plan = store.fork(base, a, b).unwrap();
        assert_eq!(plan.tree, expected);
        assert!(plan.additions.contains_key(&revised));
        assert_eq!(plan.additions.len(), 2);
    }
}

fn expect_problem(outcome: Result<Plan>, path: &str, reason: Reason) {
    match outcome.unwrap_err() {
        Refusal::Conflicts { paths, count } => {
            assert_eq!(count, 1);
            assert_eq!(
                paths,
                [Conflict {
                    path: path.to_owned(),
                    reason
                }]
            );
        }
        other => panic!("expected conflicting {path}, got {other:?}"),
    }
}

#[test]
fn ambiguous_moves_and_renamed_directories_require_review() {
    let mut store = Store::default();
    let blob = store.blob(b"original");
    let edit = store.blob(b"modified");
    let base = store.files(&[("a", blob)]);
    let left = store.files(&[("b", blob)]);
    let right = store.files(&[("c", blob)]);
    let empty = store.files(&[]);
    expect_problem(store.fork(base, left, right), "a", Reason::Rename);
    expect_problem(store.fork(base, left, empty), "a", Reason::Rename);
    let renamed_with_edits = store.files(&[("d", edit)]);
    let double = store.files(&[("x", blob), ("y", blob)]);
    let orig = store.tree(&[("old", "40000", double)]);
    let moved = store.tree(&[("a", "40000", double)]);
    let alt = store.tree(&[("b", "40000", double)]);
    let new = store.files(&[("x", blob), ("y", blob), ("z", edit)]);
    let extra = store.tree(&[("old", "40000", new)]);
    for triplet in [
        [base, renamed_with_edits, empty],
        [orig, moved, alt],
        [orig, moved, extra],
    ] {
        let [b, t, s] = triplet;
        for (u, v) in [(t, s), (s, t)] {
            assert!(matches!(
                store.fork(b, u, v),
                Err(Refusal::Limited(Conflict {
                    reason: Reason::Rename,
                    ..
                }))
            ));
        }
    }
    assert_eq!(store.fork(orig, moved, moved).unwrap().tree, moved);
}

#[test]
fn attributes_require_local_review_only_for_affected_content_merges() {
    let mut store = Store::default();
    let a = store.blob(b"a\nb\nc\n");
    let b = store.blob(b"A\nb\nc\n");
    let c = store.blob(b"a\nb\nC\n");
    let both = store.blob(b"A\nb\nC\n");
    let common = store.blob(b"# normal checkout rules\n* text=auto eol=lf\n");
    let custom = store.blob(b"*.txt -merge\n");
    let build =
        |s: &mut Store, attr, blob| s.files(&[(".gitattributes", attr), ("file.txt", blob)]);
    for attr in [common, custom] {
        let base = build(&mut store, attr, a);
        let target = build(&mut store, attr, b);
        let source = build(&mut store, attr, c);
        let result = store.fork(base, target, source);
        if attr == common {
            assert_eq!(result.unwrap().tree, build(&mut store, attr, both));
        } else {
            assert_eq!(
                result.unwrap_err(),
                Refusal::Limited(Conflict {
                    path: ".gitattributes".into(),
                    reason: Reason::Attributes
                })
            );
        }
        let add = store.files(&[(".gitattributes", attr), ("file.txt", a), ("new", b)]);
        let expected = store.files(&[(".gitattributes", attr), ("file.txt", b), ("new", b)]);
        assert_eq!(store.fork(base, target, add).unwrap().tree, expected);
    }
}

#[test]
fn no_fallback_on_content_or_path_conflicts() {
    let mut store = Store::default();
    let empty = store.files(&[]);
    let items = [b"A".as_slice(), b"B", b"C", b"\0"].map(|v| store.blob(v));
    let [base, left, right, binary] = items.map(|id| store.files(&[("abc", id)]));
    let folder = store.tree(&[("abc", "40000", base)]);
    for (a, b, c, reason) in [
        (base, left, right, Reason::Overlap),
        (empty, left, right, Reason::AddAdd),
        (base, left, empty, Reason::ModifyDelete),
        (base, left, binary, Reason::Binary),
        (empty, folder, right, Reason::FileDirectory),
    ] {
        expect_problem(store.fork(a, b, c), "abc", reason);
        expect_problem(store.fork(a, c, b), "abc", reason);
    }
    // A one-sided binary change doesn't need a text driver.
    assert_eq!(store.fork(base, binary, base).unwrap().tree, binary);
    assert_eq!(store.fork(base, binary, binary).unwrap().tree, binary);
}

#[test]
fn bounded_conflict_details_count_every_path_and_refuse_wide_output_trees() {
    let mut store = Store::default();
    let a = store.blob(b"a");
    let b = store.blob(b"b");
    let empty = store.files(&[]);
    let names: Vec<_> = (0..65).map(|i| format!("path-{i:02}")).collect();
    let mut dir = |slice: &[String], blob| {
        store.files(&slice.iter().map(|n| (n.as_str(), blob)).collect::<Vec<_>>())
    };
    let first = dir(&names[..33], a);
    let second = dir(&names[33..], b);
    let x = dir(&names[..64], a);
    let y = dir(&names[..64], b);
    assert_eq!(store.fork(empty, first, second).unwrap_err(), Unsupported);
    match store.fork(empty, x, y).unwrap_err() {
        Refusal::Conflicts { paths, count } => {
            assert_eq!(count, 64);
            assert_eq!(paths.len(), MAX_CONFLICTS);
            assert_eq!(paths[0].path, names[0]);
            assert_eq!(paths.last().unwrap().path, names[MAX_CONFLICTS - 1]);
        }
        _ => panic!("missing conflict details"),
    }
}

#[test]
fn reserve_capacity_for_result_commit_and_check_other_advertised_roots() {
    let mut store = Store::default();
    let tree = store.files(&[]);
    let base = store.commit(tree, &[], "base");
    let mut left = store.commit(tree, &[base], "left");
    let right = store.commit(tree, &[base], "right");
    // Root tree, base and two tips occupy four slots.
    for i in 4..MAX_OBJECTS - 1 {
        left = store.commit(tree, &[left], &format!("extra {i}"));
    }
    assert!(store.run(left, right).is_ok());
    let unrelated = store.commit(tree, &[], "extra unrelated root");
    assert_eq!(
        prepare(
            [left, right, unrelated].into_iter(),
            left,
            right,
            |id, _| store.0.get(&id).cloned(),
            stop()
        )
        .unwrap_err(),
        Unsupported
    );
    left = store.commit(tree, &[left], "no room for result");
    assert_eq!(store.run(left, right).unwrap_err(), Unsupported);
}

#[test]
fn graph_bytes_and_expansion_are_bounded_independently() {
    let mut store = Store::default();
    let empty = store.files(&[]);
    let entries: Vec<_> = (0u8..8)
        .map(|n| {
            (
                n.to_string(),
                store.blob(&vec![n; crate::ordinary_limits::BLOB_BYTES]),
            )
        })
        .collect();
    let huge = store.files(
        &entries
            .iter()
            .map(|(n, id)| (n.as_str(), *id))
            .collect::<Vec<_>>(),
    );
    assert_eq!(store.fork(empty, empty, huge).unwrap_err(), Unsupported);
    let id = store.blob(b"small");
    let mut repeated = store.files(&[("x", id)]);
    for _ in 0..13 {
        repeated = store.tree(&[("l", "40000", repeated), ("r", "40000", repeated)]);
    }
    assert_eq!(store.fork(empty, repeated, empty).unwrap_err(), Unsupported);
}
