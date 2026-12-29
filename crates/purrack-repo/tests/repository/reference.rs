// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A repository that the reference implementation wrote.

use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec};
use purrack_repo::store::{Blobs, Index, Store};
use purrack_repo::{BlockMap, Change, Repository, Slice, Tree, write_repository, write_slice};

use super::store::{ROOM, graph, rebuilt, segment};
use super::{LIMITS, Step, blocks_of, car, read_steps};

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

/// A slice that lacks one of its blocks is refused, and a changed byte gives either a refusal or
/// the same commit. No slice gives a different commit.
#[test]
fn a_damaged_or_incomplete_slice_gives_no_wrong_commit() {
    let steps = steps();
    let mut blocks = BlockMap::default();
    let mut tree = Tree::default();
    for step in &steps {
        let before = tree.save(&mut blocks).expect("a tree");
        let (changes, _) = step.commit(&mut tree, &mut blocks);
        if step.slice.is_empty() {
            continue;
        }
        let read = |bytes: &[u8]| {
            Slice::read(bytes, LIMITS, &before, &changes).map(|slice| {
                let blocks: BTreeMap<Cid, Vec<u8>> = slice
                    .blocks
                    .iter()
                    .map(|(cid, bytes)| (*cid, bytes.to_vec()))
                    .collect();
                (*slice.commit.cid(), blocks)
            })
        };
        let (commit, held) = read(&step.slice).expect("the slice");
        assert_eq!(commit, step.cid);
        let parts = blocks_of(&step.slice);
        for left_out in 0..parts.len() {
            let mut part = parts.clone();
            part.remove(left_out);
            assert!(read(&car(step.cid, &part)).is_err(), "{left_out}");
        }
        for place in (0..step.slice.len()).step_by(37) {
            let mut damaged = step.slice.clone();
            damaged[place] ^= 1;
            // A damaged slice is refused, or it gives this commit with these blocks.
            if let Ok((commit, blocks)) = read(&damaged) {
                assert_eq!(commit, step.cid, "{place}");
                assert_eq!(blocks, held, "{place}");
            }
        }
    }
}

/// A commit whose signature has one changed bit still reads, because reading checks no
/// signature, and the check of the signature refuses it. The commit of the fixture is the
/// one that the record signs.
#[test]
fn a_commit_with_one_changed_signature_bit_is_refused() {
    let steps = steps();
    let first = &steps[0];
    let blocks = blocks_of(&first.car);
    let mut changed = Vec::with_capacity(blocks.len());
    let mut root = None;
    for (cid, bytes) in blocks {
        if cid != first.cid {
            changed.push((cid, bytes));
            continue;
        }
        let found: Vec<usize> = bytes
            .windows(64)
            .enumerate()
            .filter(|(_, window)| *window == first.signature)
            .map(|(at, _)| at)
            .collect();
        let [at] = found[..] else {
            panic!("the signature is not in the commit once");
        };
        let mut bytes = bytes;
        bytes[at] ^= 1;
        let cid = Cid::of(Codec::Drisl, &bytes);
        root = Some(cid);
        changed.push((cid, bytes));
    }
    let root = root.expect("the commit is in the file");
    let read = Repository::read(car(root, &changed).as_slice(), LIMITS).expect("a repository");
    assert_eq!(read.commit.cid(), &root);
    assert!(first.check(&read.commit, &first.identity).is_err());
}
