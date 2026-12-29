// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A repository that the reference implementation wrote.

use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec, Data, Object};
use purrack_repo::RecordView;
use purrack_repo::store::{Blobs, Index, Store};
use purrack_repo::{
    BlockMap, Blocks as _, Change, Repository, Slice, Tree, write_repository, write_slice,
};

use super::store::{ROOM, graph, key_at, raw_node, rebuilt, segment};
use super::{LIMITS, Step, blocks_of, read_steps};

fn steps() -> Vec<Step> {
    read_steps(include_str!("../fixture/reference.json"))
}

#[test]
fn its_repository_goes_through_gts_and_new_commits() {
    let steps = steps();
    let read = steps[0].read();
    let mut store = Store::new(
        Index::new(read.commit.content().did.clone()),
        Blobs::default(),
        ROOM,
    );
    store.add(&read.blocks).expect("room");
    let mut file = segment(|writer| {
        let _ = store.checkpoint(&read.commit, writer).expect("a segment");
    });
    for step in &steps[1..] {
        let bytes = file.clone();
        let read = graph(&bytes).expect("a file");
        let blobs = Blobs::of(&read).expect("blobs");
        let index = rebuilt(&blobs, &steps).expect("an index");
        let head = index.head().expect("a commit").clone();
        let mut store = Store::new(index, blobs, ROOM);

        let mut tree = Tree::open(&head.content().data, &store).expect("a tree");
        let mut new = BlockMap::default();
        let (changes, commit) = step.write(&mut tree, &store, &mut new);
        assert_eq!(*commit.cid(), step.cid);
        store.add(&new).expect("room");
        file.extend(segment(|writer| {
            let _ = store.checkpoint(&commit, writer).expect("a segment");
        }));

        // Each side reads the slice of the other. Ours holds its blocks.
        let before = &head.content().data;
        let ours = write_slice(&commit, &changes, &store, Vec::new()).expect("a slice");
        for slice in [&step.slice, &ours] {
            let read = Slice::read(slice.as_slice(), LIMITS, before, &changes);
            let read = read.expect("a slice");
            assert_eq!(step.check(&read.commit, &step.identity), Ok(()));
        }
        let ours: BTreeMap<_, _> = blocks_of(&ours).into_iter().collect();
        for (cid, bytes) in blocks_of(&step.slice) {
            assert_eq!(ours.get(&cid), Some(&bytes), "{cid}");
        }
    }

    let last = steps.last().expect("a commit");
    let read = graph(&file).expect("a file");
    let blobs = Blobs::of(&read).expect("blobs");
    let index = rebuilt(&blobs, &steps).expect("an index");
    let head = index.head().expect("a commit").clone();
    let export = write_repository(&head, &Store::new(index, blobs, 0), Vec::new());
    let export = Repository::read(export.expect("a file").as_slice(), LIMITS);
    assert_eq!(export.expect("a repository").blocks, last.read().blocks);
}

#[test]
fn a_wrong_statement_about_its_slices_shows() {
    let steps = steps();
    let mut blocks = BlockMap::default();
    let mut tree = Tree::default();
    for step in &steps {
        let before = tree.save(&mut blocks).expect("a tree");
        let (changes, _) = step.commit(&mut tree, &mut blocks);
        if step.slice.is_empty() {
            continue;
        }
        let read =
            |changes: &[Change]| Slice::read(step.slice.as_slice(), LIMITS, &before, changes);
        assert!(read(&changes).is_ok());
        for left_out in 0..changes.len() {
            let mut fewer = changes.clone();
            fewer.remove(left_out);
            assert!(read(&fewer).is_err(), "{left_out}");
        }
    }
}

/// The checks that every view of a repository keeps, and the views themselves.
fn checked_views(repo: &Repository) -> Vec<RecordView> {
    let views = repo.records().expect("records");
    let content = repo.commit.content();
    for (index, view) in views.iter().enumerate() {
        assert_eq!(
            view.uri,
            format!("at://{}/{}", content.did.as_str(), view.path)
        );
        assert_eq!(
            (view.commit, view.tree_root),
            (*repo.commit.cid(), content.data)
        );
        assert_eq!(view.revision, content.rev);
        let bytes = repo.blocks.block(&view.record).expect("the record");
        assert_eq!(Cid::of(Codec::Drisl, &bytes), view.record);
        if let Some(next) = views.get(index + 1) {
            assert!(view.path < next.path, "{} before {}", view.path, next.path);
        }
    }
    views
}

/// A repository of two records. The first has links at its top and nested inside
/// objects and arrays, and also ordinary data that only looks like a link. The second
/// is the target of the links.
fn linked_repository(first: &Step) -> Repository {
    let mut blocks = BlockMap::default();
    let target = Object::new(vec![(
        "$type".to_owned(),
        Data::String("app.test.target".to_owned()),
    )])
    .expect("an object");
    let target = blocks.insert(Codec::Drisl, target.to_drisl());
    let outside = Cid::of(Codec::Drisl, b"outside the repository");
    let nested = Object::new(vec![
        ("ref".to_owned(), Data::Link(target)),
        (
            "items".to_owned(),
            Data::Array(vec![Data::Link(target), Data::Link(outside)]),
        ),
    ])
    .expect("an object");
    let looks_like_link = Object::new(vec![("link".to_owned(), Data::String(target.to_string()))])
        .expect("an object");
    let linked = Object::new(vec![
        ("$type".to_owned(), Data::String("app.test.note".to_owned())),
        ("text".to_owned(), Data::String(target.to_string())),
        ("raw".to_owned(), Data::Bytes(vec![0xd8, 0x2a, 0x00])),
        ("looksLikeLink".to_owned(), Data::Object(looks_like_link)),
        ("nested".to_owned(), Data::Object(nested)),
    ])
    .expect("an object");
    let linked = blocks.insert(Codec::Drisl, linked.to_drisl());
    let low = key_at(0, 'a');
    let high = key_at(0, 'm');
    let root = raw_node(
        &mut blocks,
        None,
        &[(&low, linked, None), (&high, target, None)],
    );
    let mut content = first.read().commit.content().clone();
    content.data = root;
    let commit = content.sign(first.signature).expect("a commit");
    let export = write_repository(&commit, &blocks, Vec::new()).expect("a file");
    Repository::read(export.as_slice(), LIMITS).expect("a repository")
}

#[test]
fn records_keep_their_identity_apart_from_their_commit() {
    // Only the first step is a whole repository; the others are slices.
    let steps = steps();
    let reference = checked_views(&steps[0].read());
    assert_ne!(reference.len(), 0);
    assert!(reference.iter().all(|view| view.links.is_empty()));

    let views = checked_views(&linked_repository(&steps[0]));
    let [linked, target] = views.as_slice() else {
        panic!("two records, not {}", views.len());
    };
    let outside = Cid::of(Codec::Drisl, b"outside the repository");
    // The links come in the order of the stored object, and ordinary data adds none.
    assert_eq!(linked.links, [target.record, target.record, outside]);
    assert_eq!(target.links, []);
    assert!(matches!(linked.value.get("text"), Some(Data::String(_))));
    assert!(matches!(linked.value.get("raw"), Some(Data::Bytes(_))));
    // The text of a link in an ordinary field stays text, and a plain object stays one.
    assert!(matches!(
        linked.value.get("text"),
        Some(Data::String(text)) if *text == target.record.to_string()
    ));
    assert!(matches!(
        linked.value.get("looksLikeLink"),
        Some(Data::Object(object)) if matches!(object.get("link"), Some(Data::String(_)))
    ));
}
