// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The same repository in a GTS file, read again without any index.

use std::borrow::Cow;
use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec, Did};
use purrack_repo::store::{Blobs, Index, Pinned, Store, StoreError};
use purrack_repo::{
    BlockMap, Blocks as _, Commit, Proof, Repository, Tree, write_proof, write_repository,
};
use purrdf_gts::v2::{RdfGraph, ReadGraph, ReadLimits, SegmentWriter, ValueName, read_with_limits};

use super::{LIMITS, Step, blocks_of, car, steps};

pub(super) const ROOM: usize = 1 << 20;

/// One segment that ends with a GTS commit.
pub(super) fn segment(write: impl FnOnce(&mut SegmentWriter<Vec<u8>>)) -> Vec<u8> {
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    write(&mut writer);
    writer.add_commit().expect("a commit");
    writer.into_inner()
}

pub(super) fn graph(file: &[u8]) -> Result<RdfGraph<'_>, String> {
    match read_with_limits(file, ReadLimits::default()) {
        Ok(ReadGraph::Second(graph)) => Ok(graph),
        Ok(_) => Err("a file of another generation".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

fn empty(step: &Step) -> Store<Blobs<'static>> {
    Store::new(Index::new(step.did.clone()), Blobs::default(), ROOM)
}

/// The file after the import of the first CAR file.
fn first_file(step: &Step, car: &[u8]) -> Vec<u8> {
    let read = Repository::read(car, LIMITS).expect("a repository");
    let mut store = empty(step);
    store.add(&read.blocks).expect("room");
    segment(|writer| {
        let _ = store.checkpoint(&read.commit, writer).expect("a segment");
    })
}

/// Accept the commits that the keys of the account signed.
pub(super) fn holds(steps: &[Step], commit: &Commit) -> bool {
    let mut steps = steps.iter();
    steps.any(|step| step.check(commit, &step.identity).is_ok())
}

/// Read `file` with empty indexes and give the CAR file of the newest commit.
fn reopen(file: &[u8], steps: &[Step]) -> Result<Vec<u8>, String> {
    let read = graph(file)?;
    let blobs = Blobs::of(&read).map_err(|error| error.to_string())?;
    let indexes = Index::rebuild(&blobs, &|commit| holds(steps, commit));
    let mut indexes = indexes.map_err(|error| error.to_string())?;
    let index = indexes.remove(&steps[0].did).ok_or("no commit")?;
    let head = index.head().ok_or("no commit")?.clone();
    let store = Store::new(index, blobs, 0);
    write_repository(&head, &store, Vec::new()).map_err(|error| error.to_string())
}

#[test]
fn a_file_gives_back_each_commit_without_an_index() {
    let steps = steps();
    let [first, second] = &steps;
    let mut file = first_file(first, &first.car);
    assert_eq!(reopen(&file, &steps), Ok(first.car.clone()));

    let before = file.clone();
    let read = graph(&before).expect("a file");
    let blobs = Blobs::of(&read).expect("blobs");
    let mut indexes = Index::rebuild(&blobs, &|commit| holds(&steps, commit)).expect("an index");
    let index = indexes.remove(&first.did).expect("the account");
    let mut store = Store::new(index, blobs, ROOM);

    let mut new = BlockMap::default();
    let mut tree = Tree::open(&first.data, &store).expect("a tree");
    let (_, commit) = second.write(&mut tree, &store, &mut new);
    store.add(&new).expect("room");
    file.extend(segment(|writer| {
        let _ = store.checkpoint(&commit, writer).expect("a segment");
    }));
    assert_eq!(reopen(&file, &steps), Ok(second.car.clone()));
    // The second segment holds the new blocks and the commit alone.
    let change = graph(&file[before.len()..]).expect("a file");
    assert_eq!(change.blobs.len(), new.len() + 1);

    // An independent reader of the proofs needs neither the file nor an index.
    let read = graph(&file).expect("a file");
    let blobs = Blobs::of(&read).expect("blobs");
    let mut indexes = Index::rebuild(&blobs, &|commit| holds(&steps, commit)).expect("an index");
    let index = indexes.remove(&first.did).expect("the account");
    let store = Store::new(index, blobs, 0);
    for (path, record) in &second.writes {
        let proof = write_proof(&commit, path.as_bytes(), &store, Vec::new()).expect("a proof");
        let proof = Proof::read(proof.as_slice(), LIMITS, path.as_bytes()).expect("a proof");
        assert_eq!(second.check(&proof.commit, &second.identity), Ok(()));
        let expected = record
            .as_ref()
            .map(|record| (record.cid(), record.to_drisl()));
        assert_eq!(proof.record, expected, "{path}");
    }
    // A deleted record is in the file and has no pin.
    let deleted = first.writes.iter().find(|(path, _)| path.ends_with("/05"));
    let deleted = deleted
        .and_then(|(_, record)| record.as_ref())
        .expect("a record");
    assert_eq!(store.index().pin(&deleted.cid()), None);
    assert!(store.block(&deleted.cid()).is_none());
}

#[test]
fn a_published_checkpoint_leaves_memory_and_later_blocks_stay() {
    let [first, _] = steps();
    let read = first.read();
    let mut store = empty(&first);
    store.add(&read.blocks).expect("room");
    let mut checkpoint = None;
    let file = segment(|writer| {
        checkpoint = store.checkpoint(&read.commit, writer).ok();
    });
    let mut later = BlockMap::default();
    let late = later.insert(Codec::Drisl, vec![0xA0]);
    store.add(&later).expect("room");

    let read_back = graph(&file).expect("a file");
    let blobs = Blobs::of(&read_back).expect("blobs");
    store.published(checkpoint.expect("a segment"), blobs);
    assert_eq!(store.index().head(), Some(&read.commit));
    assert!(store.block(&late).is_some());
    let export = write_repository(&read.commit, &store, Vec::new()).expect("a file");
    assert!(export == first.car);

    // Only the late block is in the next segment.
    let mut next = read.commit.content().clone();
    next.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    let next = next.sign(first.signature).expect("a commit");
    let more = segment(|writer| {
        let _ = store.checkpoint(&next, writer).expect("a segment");
    });
    let more = graph(&more).expect("a file");
    assert_eq!(more.blobs.len(), 2);
}

#[test]
fn the_order_of_a_car_file_does_not_change_the_gts_file() {
    let [first, _] = steps();
    let mut blocks = blocks_of(&first.car);
    blocks.reverse();
    blocks.extend(blocks.clone());
    let file = first_file(&first, &first.car);
    assert!(file == first_file(&first, &car(first.cid, &blocks)));
}

#[test]
fn a_damaged_or_cut_file_gives_no_wrong_repository() {
    let steps = steps();
    let file = first_file(&steps[0], &steps[0].car);
    let whole = Ok(steps[0].car.clone());
    let mut refused = 0;
    for place in (0..file.len()).step_by(61) {
        let mut damaged = file.clone();
        damaged[place] ^= 1;
        for bytes in [&damaged[..], &file[..place]] {
            let result = reopen(bytes, &steps);
            assert!(result.is_err() || result == whole, "{place}");
            refused += usize::from(result.is_err());
        }
    }
    assert!(refused > file.len() / 61, "{refused}");

    // A block after the last commit of the file is not durable.
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    writer.add_commit().expect("a commit");
    writer.add_blob(b"x", None).expect("a blob");
    let tail = writer.into_inner();
    let read = graph(&tail).expect("a file");
    assert!(matches!(Blobs::of(&read), Err(StoreError::Uncommitted)));
}

#[test]
fn an_account_sees_its_own_blocks_alone() {
    let steps = steps();
    let [first, _] = &steps;
    let own = first.read();
    let other = Did::new("did:web:cat.test").expect("a DID");
    let mut blocks = BlockMap::default();
    let record = blocks.insert(Codec::Drisl, vec![0xA0]);
    let mut tree = Tree::default();
    tree.insert(b"test.cat.note/1", record, &blocks)
        .expect("a tree");
    let mut draft = own.commit.content().clone();
    draft.did = other.clone();
    draft.data = tree.save(&mut blocks).expect("a tree");
    let theirs = draft.sign(first.signature).expect("a commit");

    let file = segment(|writer| {
        let mut store = empty(first);
        store.add(&own.blocks).expect("room");
        let _ = store.checkpoint(&own.commit, writer).expect("a segment");
        assert!(matches!(
            store.checkpoint(&theirs, writer),
            Err(StoreError::OtherAccount)
        ));
        let mut store = Store::new(Index::new(other.clone()), Blobs::default(), ROOM);
        store.add(&blocks).expect("room");
        let _ = store.checkpoint(&theirs, writer).expect("a segment");
    });
    let read = graph(&file).expect("a file");
    let blobs = Blobs::of(&read).expect("blobs");
    let indexes = Index::rebuild(&blobs, &|_| true).expect("indexes");
    assert_eq!(indexes.len(), 2);
    let store = |did| Store::new(indexes[did].clone(), blobs.clone(), 0);
    assert!(store(&other).block(&record).is_some());
    assert!(store(&first.did).block(&record).is_none());
    assert!(store(&other).block(own.commit.cid()).is_none());
    // Without a valid signature, the form of a commit gives no account.
    let indexes = Index::rebuild(&blobs, &|commit| holds(&steps, commit)).expect("indexes");
    assert_eq!(indexes.keys().collect::<Vec<_>>(), [&first.did]);
}

#[test]
fn a_checkpoint_needs_room_a_later_revision_and_its_tree() {
    let [first, _] = steps();
    let read = first.read();
    let mut small = Store::new(Index::new(first.did.clone()), Blobs::default(), 100);
    assert!(matches!(small.add(&read.blocks), Err(StoreError::Full)));
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    assert!(matches!(
        small.checkpoint(&read.commit, &mut writer),
        Err(StoreError::Missing(cid)) if cid == first.data
    ));

    let mut store = empty(&first);
    store.add(&read.blocks).expect("room");
    let mut fork = read.commit.content().clone();
    fork.prev = Some(*read.commit.cid());
    let fork = fork.sign(first.signature).expect("a commit");
    let file = segment(|writer| {
        let _ = store.checkpoint(&read.commit, writer).expect("a segment");
        // The store does not yet know of the first one.
        let _ = store.checkpoint(&fork, writer).expect("a segment");
    });
    let read_back = graph(&file).expect("a file");
    let blobs = Blobs::of(&read_back).expect("blobs");
    assert!(matches!(
        Index::rebuild(&blobs, &|_| true),
        Err(StoreError::Fork(did)) if did == first.did
    ));
    let indexes = Index::rebuild(&blobs, &|commit| commit == &read.commit);
    let index = indexes
        .expect("an index")
        .remove(&first.did)
        .expect("the account");
    let store = Store::new(index, blobs, ROOM);
    assert!(matches!(
        store.checkpoint(&fork, &mut writer),
        Err(StoreError::Revision)
    ));
}

#[test]
fn bytes_that_do_not_have_both_names_are_absent() {
    struct Wrong(BTreeMap<[u8; 32], Vec<u8>>);
    impl Pinned for Wrong {
        fn blob(&self, pin: &ValueName) -> Option<Cow<'_, [u8]>> {
            self.0
                .get(&pin.digest)
                .map(|bytes| Cow::Borrowed(&bytes[..]))
        }
    }
    let steps = steps();
    let file = first_file(&steps[0], &steps[0].car);
    let read_back = graph(&file).expect("a file");
    let blobs = Blobs::of(&read_back).expect("blobs");
    let index = Index::rebuild(&blobs, &|_| true).expect("an index");
    let index = index[&steps[0].did].clone();
    let top: Cid = steps[0].data;
    let pin = *index.pin(&top).expect("a pin");
    let mut bytes = blobs.blob(&pin).expect("a blob").into_owned();
    let store = |bytes: &[u8]| {
        let source = Wrong(BTreeMap::from([(pin.digest, bytes.to_vec())]));
        Store::new(index.clone(), source, 0)
    };
    assert!(store(&bytes).block(&top).is_some());
    bytes[5] ^= 1;
    assert!(store(&bytes).block(&top).is_none());
}
