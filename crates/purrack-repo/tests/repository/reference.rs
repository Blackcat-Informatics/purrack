// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A repository that the reference implementation wrote.

use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec};
use purrack_repo::store::{Blobs, Index, Store};
use purrack_repo::{
    BlockMap, Blocks as _, Change, Repository, Slice, Tree, write_repository, write_slice,
};

use super::store::{ROOM, graph, rebuilt, segment};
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

#[test]
fn records_keep_their_identity_apart_from_their_commit() {
    // Only the first step is a whole repository; the others are slices.
    let steps = steps();
    let repo = steps[0].read();
    {
        let views = repo.records().expect("records");
        assert_ne!(views.len(), 0);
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
    }
}
