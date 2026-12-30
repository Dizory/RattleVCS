// SPDX-License-Identifier: MIT
//! Real canonical objects in memory. Integration tests also compare accepted
//! trees, fetched commits and refusals against the stock Git executable.
use super::{graph::Graph, *};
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

    fn editor_fork(&mut self, base: Id, target: Id, source: Id) -> (Id, Id, Id) {
        let ancestor = self.commit(base, &[], "base");
        let target = self.commit(target, &[ancestor], "target");
        let source = self.commit(source, &[ancestor], "source");
        (ancestor, target, source)
    }

    fn editor(&self, target: Id, source: Id) -> Result<ResolutionPlan> {
        resolution(
            [target, source].into_iter(),
            target,
            source,
            |id, _| self.0.get(&id).cloned(),
            stop(),
        )
    }

    fn file_tree(&mut self, name: &str, data: &[u8]) -> Id {
        let id = self.blob(data);
        self.files(&[(name, id)])
    }
}

#[test]
fn browser_commit_preserves_siblings_modes_and_crlf() {
    let mut store = Store::default();
    let original = store.blob(b"prior\r\nline\r\n");
    let keep = store.blob(b"\0binary sibling");
    let notes = store.tree(&[("One file.txt", "100755", original)]);
    let root = store.tree(&[("notes.keep", "100644", keep), ("notes", "40000", notes)]);
    let start = store.commit(root, &[], "original");
    let mut edit = FileEdit {
        operation: EditOperation::Modify,
        path: "notes/One file.txt",
        text: "new\nline\n",
        actor: "alice",
        timestamp: 2,
        subject: "Edit the executable text file",
    };
    let publish = |store: &Store, parent: Option<Id>, edit: &FileEdit<'_>| {
        edit_file(parent.into_iter(), parent, edit, |id, _| store.0.get(&id).cloned(), stop())
    };
    let add_objects = |store: &mut Store, publication: Publication| {
        for (id, raw) in publication.additions {
            let (_, body) = crate::canonical_parts(&raw).unwrap();
            store.0.insert(id, body.to_owned());
        }
        publication.commit
    };
    let first = publish(&store, Some(start), &edit).unwrap();
    let first = add_objects(&mut store, first);
    let first_graph = Graph::load([first].into_iter(), |id, _| store.0.get(&id).cloned(), stop()).unwrap();
    let (tree, parents) = &first_graph.commits[&first];
    assert_eq!(parents, &[start]);
    let entries = &first_graph.trees[tree];
    assert_eq!(entries[0].1.id, keep);
    let file = first_graph.trees[&entries[1].1.id][0].1;
    assert_eq!(file.mode, 2);
    assert_eq!(first_graph.objects[&file.id].body, b"new\r\nline\r\n");
    assert!(matches!(publish(&store, Some(first), &edit), Err(EditError::Conflict)));

    edit.operation = EditOperation::Delete;
    edit.text = "";
    let removal = publish(&store, Some(first), &edit).unwrap();
    let last = add_objects(&mut store, removal);
    let last_graph = Graph::load([last].into_iter(), |id, _| store.0.get(&id).cloned(), stop()).unwrap();
    let (tree, parents) = &last_graph.commits[&last];
    assert_eq!(parents, &[first]);
    assert_eq!(last_graph.trees[tree].len(), 1);
    assert_eq!(last_graph.trees[tree][0].1.id, keep);

    edit.operation = EditOperation::Add;
    assert!(publish(&store, None, &edit).is_ok());
    edit.path = "notes/.git/config";
    assert!(matches!(publish(&store, Some(last), &edit), Err(EditError::Invalid)));
}

#[test]
fn squash_records_one_parent_and_retains_the_exact_source() {
    let mut store = Store::default();
    let base_tree = store.files(&[]);
    let base = store.commit(base_tree, &[], "base");
    let source_blob = store.blob(b"source\n");
    let target_blob = store.blob(b"target\n");
    let source_tree = store.files(&[("source",source_blob)]);
    let target_tree = store.files(&[("target",target_blob)]);
    let combined = store.files(&[("source",source_blob),("target",target_blob)]);
    let source = store.commit(source_tree, &[base], "source");
    let target = store.commit(target_tree, &[base], "target");
    for (old, expected_tree) in [(base,source_tree),(target,combined)] {
        let plan = prepare_squash([old,source].into_iter(),old,source,
            |id,_|store.0.get(&id).cloned(),stop()).unwrap();
        assert_eq!((plan.ancestor,plan.tree),(base,expected_tree));
        let publication = plan.commit("owner",42,"Squash changes","").unwrap();
        let raw = &publication.additions[&publication.commit];
        let (_,body) = crate::canonical_parts(raw).unwrap();
        let packet = crate::graph_links::packet(&[&b"C"[..],body].concat()).unwrap();
        assert_eq!(&packet[5..6],&[1]);
        assert_eq!(&packet[26..46],&old);
        let source = format!("{SQUASH_SOURCE_HEADER} {}\n",hex(source));
        assert!(body.windows(source.len()).any(|line|line==source.as_bytes()));
    }
}

#[test]
fn editor_keeps_independent_changes_and_uses_source_as_first_parent() {
    let mut store = Store::default();
    let base_a = store.blob(b"head\nfirst gap\nbeta\nsecond gap\nmid\nthird gap\ntail\n");
    let target_a = store.blob(b"head\nfirst gap\nTARGET\nsecond gap\nMID\nthird gap\nTHEIRS\n");
    let source_a = store.blob(b"HEAD\nfirst gap\nSOURCE\nsecond gap\nmid\nthird gap\nOURS\n");
    let target_b = store.blob("один\r\nдва".as_bytes());
    let source_b = store.blob("три\r\nчетыре".as_bytes());
    let unchanged = store.blob(b"\0an untouched binary object");
    let target_only = store.blob(b"keep this addition");
    let base = store.files(&[("a", base_a), ("binary", unchanged)]);
    let target = store.files(&[
        ("a", target_a),
        ("b", target_b),
        ("binary", unchanged),
        ("z", target_only),
    ]);
    let source = store.files(&[("a", source_a), ("b", source_b), ("binary", unchanged)]);
    let (ancestor, target, source) = store.editor_fork(base, target, source);
    assert!(matches!(
        store.run(target, source),
        Err(Refusal::Conflicts { .. })
    ));
    let editor = store.editor(target, source).unwrap();
    assert_eq!(editor.ancestor, ancestor);
    assert_eq!(
        editor.files,
        [
            ConflictFile {
                path: "a".into(),
                chunks: vec![
                    Chunk::Common("HEAD\nfirst gap\n".into()),
                    Chunk::Conflict {
                        source: "SOURCE\n".into(),
                        target: "TARGET\n".into()
                    },
                    Chunk::Common("second gap\nMID\nthird gap\n".into()),
                    Chunk::Conflict {
                        source: "OURS\n".into(),
                        target: "THEIRS\n".into()
                    },
                ],
            },
            ConflictFile {
                path: "b".into(),
                chunks: vec![Chunk::Conflict {
                    source: "три\nчетыре".into(),
                    target: "один\nдва".into(),
                }],
            },
        ]
    );
    let replacements = ["both\n", "", "новая\nстрока"];
    let results = editor.results(&replacements).unwrap();
    assert_eq!(
        results,
        [
            "HEAD\nfirst gap\nboth\nsecond gap\nMID\nthird gap\n",
            "новая\nстрока"
        ]
    );
    let expected_a = store.blob(results[0].as_bytes());
    let expected_b = store.blob("новая\r\nстрока".as_bytes());
    let expected_tree = store.files(&[
        ("a", expected_a),
        ("b", expected_b),
        ("binary", unchanged),
        ("z", target_only),
    ]);
    let plan = editor.resolve(&replacements).unwrap();
    assert_eq!(plan.tree, expected_tree);
    let published = plan
        .commit("dev.name", 42, "Resolve conflicts", "")
        .unwrap();
    let (_, body) = crate::canonical_parts(&published.additions[&published.commit]).unwrap();
    assert!(body.starts_with(
        format!(
            "tree {}\nparent {}\nparent {}\n",
            hex(expected_tree),
            hex(source),
            hex(target)
        )
        .as_bytes()
    ));
}

#[test]
fn editor_keeps_insertions_at_touching_boundaries_and_true_deletions() {
    let mut store = Store::default();
    let base = store.file_tree("f", b"a\nb\ngap\nc\nd\nend");
    let target = store.file_tree("f", b"a\ninserted\nb\ngap\nD\nend");
    let source = store.file_tree("f", b"a\nB\ngap\nc\nd\nfinished");
    let (_, target, source) = store.editor_fork(base, target, source);
    let editor = store.editor(target, source).unwrap();
    assert_eq!(
        editor.files[0].chunks,
        [
            Chunk::Common("a\n".into()),
            Chunk::Conflict {
                source: "B\n".into(),
                target: "inserted\nb\n".into()
            },
            Chunk::Common("gap\n".into()),
            Chunk::Conflict {
                source: "c\nd\nfinished".into(),
                target: "D\nend".into()
            },
        ]
    );
    assert_eq!(
        editor.results(&["inserted\nB\n", "D\nfinished"]).unwrap(),
        ["a\ninserted\nB\ngap\nD\nfinished"]
    );
    assert_eq!(editor.results(&["", ""]).unwrap(), ["a\ngap\n"]);
    assert!(editor.results(&["bad boundary", "final"]).is_err());
}

#[test]
fn editor_keeps_shared_insertions_once_and_untouched_unterminated_last_line() {
    let mut store = Store::default();
    let base = store.file_tree("f", b"a\nb\ngap\nc\nd\nuntouched");
    let target = store.file_tree("f", b"a\nT\nb\ngap\nc\nshared\nd\nuntouched");
    let source = store.file_tree("f", b"a\nS\nb\ngap\nc\nshared\nd\nuntouched");
    let (_, target, source) = store.editor_fork(base, target, source);
    let editor = store.editor(target, source).unwrap();
    assert_eq!(
        editor.files[0].chunks,
        [
            Chunk::Common("a\n".into()),
            Chunk::Conflict {
                source: "S\n".into(),
                target: "T\n".into()
            },
            Chunk::Common("b\ngap\nc\nshared\nd\nuntouched".into()),
        ]
    );
    assert_eq!(
        editor.results(&["S\nT\n"]).unwrap(),
        ["a\nS\nT\nb\ngap\nc\nshared\nd\nuntouched"]
    );
}

#[test]
fn editor_gives_whole_file_when_alignment_is_ambiguous() {
    let mut store = Store::default();
    let base = store.file_tree("f", b"c\nb\na\na\n");
    let target = store.file_tree("f", b"b\na\na\na\n");
    let source = store.file_tree("f", b"c\nb\na\na\na\n");
    let (_, target, source) = store.editor_fork(base, target, source);
    let editor = store.editor(target, source).unwrap();
    assert_eq!(
        editor.files[0].chunks,
        [Chunk::Conflict {
            source: "c\nb\na\na\na\n".into(),
            target: "b\na\na\na\n".into()
        }]
    );
}

#[test]
fn editor_refuses_non_text_modes_deletion_and_custom_attributes() {
    let mut store = Store::default();
    for data in [
        b"\xff\n".as_slice(),
        b"plain\0\n",
        b"plain\x07\n",
        b"version https://git-lfs.github.com/spec/v1\n",
        b"mixed\r\neols\n",
        b"lone\r",
        b"different style\r\n",
    ] {
        let base = store.file_tree("f", b"base\n");
        let target = store.file_tree("f", b"target\n");
        let source = store.file_tree("f", data);
        let (_, target, source) = store.editor_fork(base, target, source);
        assert!(
            matches!(store.editor(target, source), Err(Refusal::Conflicts { paths, .. }) if paths[0].reason == Reason::Binary)
        );
    }
    let base = store.file_tree("f", b"base\n");
    let target = store.file_tree("f", b"target\n");
    let source = store.files(&[]);
    let (_, target, source) = store.editor_fork(base, target, source);
    assert!(
        matches!(store.editor(target, source), Err(Refusal::Conflicts { paths, .. }) if paths[0].reason == Reason::ModifyDelete)
    );

    let a = store.blob(b"target\n");
    let b = store.blob(b"source\n");
    let plain = store.files(&[("f", a)]);
    let execute = store.tree(&[("f", "100755", b)]);
    let empty = store.files(&[]);
    let (_, target, source) = store.editor_fork(empty, plain, execute);
    assert!(
        matches!(store.editor(target, source), Err(Refusal::Conflicts { paths, .. }) if paths[0].reason == Reason::Mode)
    );

    let attr = store.blob(b"* merge=custom\n");
    let base = store.files(&[(".gitattributes", attr)]);
    let target = store.files(&[(".gitattributes", attr), ("f", a)]);
    let source = store.files(&[(".gitattributes", attr), ("f", b)]);
    let (_, target, source) = store.editor_fork(base, target, source);
    assert!(matches!(
        store.editor(target, source),
        Err(Refusal::Limited(Conflict {
            reason: Reason::Attributes,
            ..
        }))
    ));
}

#[test]
fn editor_preserves_markdown_underlines_but_refuses_a_new_separator() {
    let mut store = Store::default();
    let base = store.file_tree("doc.md", b"Heading\n=======\n\nbase\n");
    let target = store.file_tree("doc.md", b"Heading\n=======\n\ntarget\n");
    let source = store.file_tree("doc.md", b"Heading\n=======\n\nsource\n");
    let (_, target, source) = store.editor_fork(base, target, source);
    let editor = store.editor(target, source).unwrap();
    assert!(editor.results(&["=======\n"]).is_err());
    let expected = store.file_tree("doc.md", b"Heading\n=======\n\nedited\n");
    assert_eq!(editor.resolve(&["edited\n"]).unwrap().tree, expected);
}

#[test]
fn editor_validates_exact_replacements_and_ignores_mutated_public_metadata() {
    let mut store = Store::default();
    let base = store.file_tree("f", b"base");
    let target = store.file_tree("f", b"target");
    let source = store.file_tree("f", b"source");
    let (ancestor, target, source) = store.editor_fork(base, target, source);
    let mut editor = store.editor(target, source).unwrap();
    for bad in [
        "<<<<<<< HEAD\n",
        "  ||||||| base\n",
        "=======\n",
        ">>>>>>> feature\n",
        "NUL\0here",
        "escape\x1b",
        "a\r\nb",
        "\u{0085}",
        "version https://git-lfs.github.com/spec/v1\n",
    ] {
        assert!(editor.results(&[bad]).is_err(), "{bad:?}");
    }
    assert!(editor.results(&[]).is_err());
    assert!(editor.results(&["a", "b"]).is_err());
    assert!(editor.results(&[&"x".repeat(8193)]).is_err());
    assert_eq!(editor.results(&[&"x".repeat(8192)]).unwrap()[0].len(), 8192);
    editor.ancestor = [0; 20];
    editor.files[0].path = "unverified".into();
    editor.files[0].chunks.clear();
    let expected = store.file_tree("f", b"");
    let plan = editor.resolve(&[""]).unwrap();
    assert_eq!(plan.ancestor, ancestor);
    assert_eq!(plan.tree, expected);
}

#[test]
fn editor_bounds_files_blocks_and_display_bytes() {
    let mut store = Store::default();
    let empty = store.files(&[]);
    let target_blob = store.blob(b"target");
    let source_blob = store.blob(b"source");
    let paths = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let target = store.files(&paths.map(|path| (path, target_blob)));
    let source = store.files(&paths.map(|path| (path, source_blob)));
    let (_, target, source) = store.editor_fork(empty, target, source);
    assert!(
        matches!(store.editor(target, source), Err(Refusal::Limited(Conflict { path, reason: Reason::TooLarge })) if path == "i")
    );

    let lines = |prefix| {
        (0..25)
            .map(|i| format!("{prefix}-{i}\ngap-{i}\n"))
            .collect::<String>()
    };
    let base = store.file_tree("f", lines("base").as_bytes());
    let target = store.file_tree("f", lines("target").as_bytes());
    let source = store.file_tree("f", lines("source").as_bytes());
    let (_, target, source) = store.editor_fork(base, target, source);
    assert!(
        matches!(store.editor(target, source), Err(Refusal::Limited(Conflict { path, reason: Reason::TooLarge })) if path == "f")
    );

    let target = store.file_tree("f", "y".repeat(10 * 1024).as_bytes());
    let source = store.file_tree("f", "x".repeat(10 * 1024 + 1).as_bytes());
    let (_, target, source) = store.editor_fork(empty, target, source);
    assert!(
        matches!(store.editor(target, source), Err(Refusal::Limited(Conflict { path, reason: Reason::TooLarge })) if path == "f")
    );
}

#[test]
fn editor_refuses_rename_conflicts_and_unadvertised_tips() {
    let mut store = Store::default();
    let old = store.blob(b"old");
    let a = store.blob(b"target");
    let b = store.blob(b"source");
    let base = store.files(&[("old", old)]);
    let target = store.files(&[("new", a)]);
    let source = store.files(&[("new", b), ("old", old)]);
    let (_, target, source) = store.editor_fork(base, target, source);
    assert!(matches!(
        store.editor(target, source),
        Err(Refusal::Limited(Conflict {
            reason: Reason::Rename,
            ..
        }))
    ));
    assert_eq!(
        resolution(
            [target].into_iter(),
            target,
            source,
            |id, _| store.0.get(&id).cloned(),
            stop()
        )
        .unwrap_err(),
        Unsupported
    );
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
fn branch_update_preserves_the_approved_clean_tree_and_swaps_only_the_parents() {
    let mut store = Store::default();
    let base = store.file_tree("profile.ini", b"width = 1\r\n# sizes\r\nheight = 2");
    let left = store.file_tree("profile.ini", b"width = 3\r\n# sizes\r\nheight = 2");
    let right = store.file_tree("profile.ini", b"width = 1\r\n# sizes\r\nheight = 4");
    let (ancestor, target, source) = store.editor_fork(base, left, right);
    let forward = store.run(target, source).unwrap();
    let update = store.run(target, source).unwrap().onto_source();
    assert_eq!(update.ancestor, ancestor);
    assert_eq!(update.parents, [source, target]);
    assert_eq!(forward.parents, [target, source]);
    assert_eq!(update.tree, forward.tree);
    assert_eq!(update.additions, forward.additions);
    let commit = update.commit("reviewer", 45, "Update branch", "").unwrap();
    let raw = &commit.additions[&commit.commit];
    let expected = format!("tree {}\nparent {}\nparent {}\n", hex(forward.tree), hex(source), hex(target));
    assert!(raw.windows(expected.len()).any(|part| part == expected.as_bytes()));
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
    let beyond_limit = MAX_BYTES / crate::ordinary_limits::BLOB_BYTES + 1;
    let entries: Vec<_> = (0..beyond_limit)
        .map(|n| {
            (
                format!("{n:02}"),
                store.blob(&vec![n as u8; crate::ordinary_limits::BLOB_BYTES]),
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
