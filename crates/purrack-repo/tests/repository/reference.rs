// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A repository that the reference implementation wrote.

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec};
use purrack_repo::store::{Blobs, Index, Store};
use purrack_repo::{
    BlockMap, Change, Repository, Slice, Tree, write_proof, write_repository, write_slice,
};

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

/// A key that no commit of the fixture holds, so each commit also gives one absent proof.
const ABSENT: &str = "test.purrack.note/zzz-absent";

/// The writer of the independent reader's check, after a GTS reopen. The file grows by
/// one commit at a time. Before each export the file is read again with empty indexes, and
/// the repository, the slice and the proofs are written from that reopened store. The
/// changes that a slice states come from the write of the same commit in memory.
/// `PURRACK_QUALIFY_DIR` names an empty directory, and the output goes to its `out/`.
///
/// `N.proofs` holds all proofs of commit `N`. Before the bytes of each proof stands a line
/// with the record key, `present` or `absent`, and the number of those bytes.
#[test]
#[ignore = "needs PURRACK_QUALIFY_DIR; writes the inputs of the independent reader"]
fn qualification_writer_after_a_gts_reopen() {
    let root = std::path::PathBuf::from(std::env::var_os("PURRACK_QUALIFY_DIR").expect("a dir"));
    let dir = root.join("out");
    std::fs::create_dir_all(&dir).expect("a dir");
    let steps = steps();
    let first = &steps[0];
    let read = Repository::read(first.car.as_slice(), LIMITS).expect("a repository");
    let mut store = Store::new(Index::new(first.did.clone()), Blobs::default(), ROOM);
    store.add(&read.blocks).expect("room");
    let mut file = segment(|writer| {
        let _ = store.checkpoint(&read.commit, writer).expect("a segment");
    });
    let mut keys = BTreeSet::new();
    for (index, step) in steps.iter().enumerate() {
        let mut changes = Vec::new();
        let mut extra = Vec::new();
        if index > 0 {
            let read = graph(&file).expect("a file");
            let blobs = Blobs::of(&read).expect("blobs");
            let found = rebuilt(&blobs, &steps).expect("an index");
            let head = found.head().expect("a commit").clone();
            let mut store = Store::new(found, blobs, ROOM);
            let mut tree = Tree::open(&head.content().data, &store).expect("a tree");
            let mut new = BlockMap::default();
            let (made, commit) = step.write(&mut tree, &store, &mut new);
            assert_eq!(*commit.cid(), step.cid);
            changes = made;
            store.add(&new).expect("room");
            extra = segment(|writer| {
                let _ = store.checkpoint(&commit, writer).expect("a segment");
            });
        }
        file.extend(extra);
        // The export reads the file again with empty indexes.
        let read = graph(&file).expect("a file");
        let blobs = Blobs::of(&read).expect("blobs");
        let found = rebuilt(&blobs, &steps).expect("an index");
        let head = found.head().expect("a commit").clone();
        assert_eq!(*head.cid(), step.cid);
        let store = Store::new(found, blobs, ROOM);
        let car = write_repository(&head, &store, Vec::new()).expect("a repository");
        std::fs::write(dir.join(format!("{index}.car")), car).expect("a write");
        if index > 0 {
            let slice = write_slice(&head, &changes, &store, Vec::new()).expect("a slice");
            std::fs::write(dir.join(format!("{index}.slice.car")), slice).expect("a write");
        }
        keys.extend(step.writes.iter().map(|(path, _)| path.clone()));
        let mut proofs = Vec::new();
        for key in keys
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(ABSENT))
        {
            let tree = Tree::open(&head.content().data, &store).expect("a tree");
            let present = tree
                .get(key.as_bytes(), &store)
                .expect("a lookup")
                .is_some();
            let kind = if present { "present" } else { "absent" };
            let rkey = key.rsplit('/').next().expect("a record key");
            let proof = write_proof(&head, key.as_bytes(), &store, Vec::new()).expect("a proof");
            proofs.extend(format!("{rkey} {kind} {}\n", proof.len()).into_bytes());
            proofs.extend(proof);
        }
        std::fs::write(dir.join(format!("{index}.proofs")), proofs).expect("a write");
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

/// The writer of the offline signature case. The shell runs it with `PURRACK_QUALIFY_DIR` set to
/// an empty directory. It writes the first commit of the fixture as it was, and the same file
/// with one bit of the commit's signature changed. Every other block keeps its place and bytes.
#[test]
#[ignore = "needs PURRACK_QUALIFY_DIR; writes the signature case for the independent reader"]
fn qualification_writer_signature_case() {
    let dir = std::path::PathBuf::from(std::env::var_os("PURRACK_QUALIFY_DIR").expect("a dir"))
        .join("out");
    std::fs::create_dir_all(&dir).expect("a dir");
    let steps = steps();
    let first = &steps[0];
    std::fs::write(dir.join("orig.car"), &first.car).expect("a write");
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
    std::fs::write(dir.join("changed.car"), car(root, &changed)).expect("a write");
}
