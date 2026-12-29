// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The same repository in a GTS file, read again without any index.

use std::borrow::Cow;
use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec, Data, Did, Object};
use purrack_repo::store::{Blobs, Index, Pinned, Store, StoreError};
use purrack_repo::tree::depth;
use purrack_repo::{
    BlockMap, Blocks as _, Commit, Proof, Repository, Tree, TreeError, write_proof,
    write_repository,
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

/// The index of the account of `steps`, built from the file alone.
pub(super) fn rebuilt(blobs: &Blobs<'_>, steps: &[Step]) -> Result<Index, StoreError> {
    let mut indexes = Index::rebuild(blobs, &|commit| holds(steps, commit))?;
    indexes.remove(&steps[0].did).expect("the account")
}

/// Read `file` with empty indexes and give the CAR file of the newest commit.
fn reopen(file: &[u8], steps: &[Step]) -> Result<Vec<u8>, String> {
    let read = graph(file)?;
    let blobs = Blobs::of(&read).map_err(|error| error.to_string())?;
    let mut indexes = Index::rebuild(&blobs, &|commit| holds(steps, commit))
        .map_err(|error| error.to_string())?;
    let index = indexes.remove(&steps[0].did).ok_or("no commit")?;
    let index = index.map_err(|error| error.to_string())?;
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
    let index = rebuilt(&blobs, &steps).expect("an index");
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
    let index = rebuilt(&blobs, &steps).expect("an index");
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
    let checkpoint = checkpoint.expect("a segment");
    let mut other = Store::new(
        Index::new(Did::new("did:web:cat.test").expect("a DID")),
        blobs.clone(),
        ROOM,
    );
    assert!(matches!(
        other.published(checkpoint.clone(), blobs.clone()),
        Err(StoreError::OtherAccount)
    ));
    assert_eq!(other.index().head(), None);
    store
        .published(checkpoint.clone(), blobs.clone())
        .expect("a later commit");
    assert!(matches!(
        store.published(checkpoint, blobs),
        Err(StoreError::Revision)
    ));
    assert_eq!(store.index().head(), Some(&read.commit));
    assert!(store.block(&late).is_some());
    let export = write_repository(&read.commit, &store, Vec::new()).expect("a file");
    assert!(export == first.car);

    // The next commit does not reach the late block, so it stands alone.
    let mut next = read.commit.content().clone();
    next.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    let next = next.sign(first.signature).expect("a commit");
    let more = segment(|writer| {
        let _ = store.checkpoint(&next, writer).expect("a segment");
    });
    let more = graph(&more).expect("a file");
    assert_eq!(more.blobs.len(), 1);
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
#[expect(
    clippy::too_many_lines,
    reason = "one file holds two accounts, and each check reuses its state"
)]
fn an_account_sees_its_own_blocks_alone() {
    let steps = steps();
    let [first, _] = &steps;
    let own = first.read();
    let other = Did::new("did:web:cat.test").expect("a DID");
    let mut blocks = BlockMap::default();
    let record = blocks.insert(Codec::Drisl, vec![0xA0]);
    // A record can be a commit that the first account signed for another host.
    let mut moved = own.commit.content().clone();
    moved.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    moved.data = record;
    let moved = moved.sign(first.signature).expect("a commit");
    let moved = blocks.insert(Codec::Drisl, moved.bytes().to_vec());
    let mut tree = Tree::default();
    for (key, record) in [("test.cat.note/1", record), ("test.cat.note/2", moved)] {
        tree.insert(key.as_bytes(), record, &blocks)
            .expect("a tree");
    }
    let mut draft = own.commit.content().clone();
    draft.did = other.clone();
    draft.data = tree.save(&mut blocks).expect("a tree");
    let theirs = draft.clone().sign(first.signature).expect("a commit");
    let lost = Cid::of(Codec::Drisl, b"lost");
    draft.did = Did::new("did:web:dog.test").expect("a DID");
    draft.data = lost;
    let broken = draft.sign(first.signature).expect("a commit");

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
        // Another writer left out the tree of a third account.
        let label = Some("application/x.purrack.commit");
        writer.add_blob(broken.bytes(), label).expect("a blob");
    });
    let read = graph(&file).expect("a file");
    let blobs = Blobs::of(&read).expect("blobs");
    let indexes = Index::rebuild(&blobs, &|_| true).expect("indexes");
    assert_eq!(indexes.len(), 3);
    assert!(matches!(
        indexes[&broken.content().did],
        Err(StoreError::Tree(TreeError::Missing(cid))) if cid == lost
    ));
    let index = |did| indexes[did].as_ref().expect("an index").clone();
    assert_eq!(index(&first.did).head(), Some(&own.commit));
    let store = |did| Store::new(index(did), blobs.clone(), ROOM);
    assert!(store(&other).block(&record).is_some());
    assert!(store(&first.did).block(&record).is_none());
    assert!(store(&other).block(own.commit.cid()).is_none());
    let own_store = store(&first.did);
    assert!(write_repository(&own.commit, &own_store, Vec::new()).expect("a file") == first.car);
    let mut expected = blocks.clone();
    expected.insert(Codec::Drisl, theirs.bytes().to_vec());
    let export = write_repository(&theirs, &store(&other), Vec::new()).expect("a file");
    let export = Repository::read(export.as_slice(), LIMITS);
    assert_eq!(export.expect("a repository").blocks, expected);

    // A tree cannot take a block of another account by its identifier.
    let (_, foreign) = own
        .tree
        .entries(&[], &own.blocks)
        .next()
        .expect("a record")
        .expect("a record");
    let mut thief = store(&other);
    let mut blocks = BlockMap::default();
    tree.insert(b"test.cat.note/3", foreign, &thief)
        .expect("a tree");
    let mut draft = theirs.content().clone();
    draft.data = tree.save(&mut blocks).expect("a tree");
    draft.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    thief.add(&blocks).expect("room");
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    let stolen = draft.sign(first.signature).expect("a commit");
    assert!(matches!(
        thief.checkpoint(&stolen, &mut writer),
        Err(StoreError::Missing(cid)) if cid == foreign
    ));

    // Nor through a record with the form of a node, which becomes a tree later.
    let mut blocks = BlockMap::default();
    let mut inner = Tree::default();
    inner
        .insert(b"test.cat.note/4", foreign, &blocks)
        .expect("a tree");
    let hidden = inner.save(&mut blocks).expect("a tree");
    let mut outer = Tree::default();
    outer
        .insert(b"test.cat.note/5", hidden, &blocks)
        .expect("a tree");
    let mut draft = theirs.content().clone();
    draft.data = outer.save(&mut blocks).expect("a tree");
    draft.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    let carrier = draft.clone().sign(first.signature).expect("a commit");
    let mut thief = store(&other);
    thief.add(&blocks).expect("room");
    let more = segment(|writer| {
        let _ = thief.checkpoint(&carrier, writer).expect("a segment");
    });
    let longer = [file.as_slice(), &more].concat();
    let read = graph(&longer).expect("a file");
    let longer = Blobs::of(&read).expect("blobs");
    let mut indexes = Index::rebuild(&longer, &|_| true).expect("indexes");
    let index = indexes.remove(&other).expect("the account");
    let thief = Store::new(index.expect("an index"), longer, ROOM);
    draft.data = hidden;
    draft.rev = "3mzzzzzzzzzz3".parse().expect("a TID");
    let stolen = draft.sign(first.signature).expect("a commit");
    assert!(matches!(
        thief.checkpoint(&stolen, &mut writer),
        Err(StoreError::Missing(cid)) if cid == foreign
    ));

    // A commit without a valid signature is reported, and hides no other account.
    let indexes = Index::rebuild(&blobs, &|commit| holds(&steps, commit)).expect("indexes");
    assert!(indexes[&first.did].is_ok());
    assert!(matches!(indexes[&other], Err(StoreError::Refused)));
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
    let index = |holds: &dyn Fn(&Commit) -> bool| {
        let mut indexes = Index::rebuild(&blobs, holds).expect("indexes");
        indexes.remove(&first.did).expect("the account")
    };
    assert!(matches!(index(&|_| true), Err(StoreError::Fork)));
    let index = index(&|commit| commit == &read.commit).expect("an index");
    let store = Store::new(index, blobs, ROOM);
    assert!(matches!(
        store.checkpoint(&fork, &mut writer),
        Err(StoreError::Revision)
    ));
}

#[test]
fn a_head_that_does_not_read_back_is_not_written() {
    let [first, _] = steps();
    let read = first.read();
    let mut store = empty(&first);
    store.add(&read.blocks).expect("room");
    // The signer may name a prev that is not DRISL. Reading it would fail.
    let mut draft = read.commit.content().clone();
    draft.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    draft.prev = Some(Cid::of(Codec::Raw, b"x"));
    let head = draft.sign(first.signature).expect("a commit");
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    assert!(matches!(
        store.checkpoint(&head, &mut writer),
        Err(StoreError::Commit(_))
    ));
    assert_eq!(
        writer.into_inner(),
        SegmentWriter::new(Vec::new())
            .expect("a segment")
            .into_inner()
    );
}

#[test]
fn a_checkpoint_publishes_only_into_the_store_that_made_it() {
    let [first, _] = steps();
    let read = first.read();
    let mut store = empty(&first);
    store.add(&read.blocks).expect("room");
    let mut checkpoint = None;
    let file = segment(|writer| {
        checkpoint = store.checkpoint(&read.commit, writer).ok();
    });
    let read_back = graph(&file).expect("a file");
    let blobs = Blobs::of(&read_back).expect("blobs");
    store
        .published(checkpoint.expect("a checkpoint"), blobs)
        .expect("the store that made it");

    let mut next = read.commit.content().clone();
    next.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
    let next = next.sign(first.signature).expect("a commit");
    let mut later = None;
    let file = segment(|writer| {
        later = store.checkpoint(&next, writer).ok();
    });
    let later = later.expect("a checkpoint");
    // A store that never published the first checkpoint must not take the second.
    let mut fresh = empty(&first);
    let read_back = graph(&file).expect("a file");
    let blobs = Blobs::of(&read_back).expect("blobs");
    assert!(matches!(
        fresh.published(later.clone(), blobs.clone()),
        Err(StoreError::Revision)
    ));
    assert!(store.published(later, blobs).is_ok());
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
    let index = rebuilt(&blobs, &steps).expect("an index");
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

/// A key with the given layer, which begins with the letter.
pub(super) fn key_at(layer: u8, letter: char) -> Vec<u8> {
    (0..1_000_000)
        .map(|number| format!("test.cat.note/{letter}{number}").into_bytes())
        .find(|key| depth(key) == layer)
        .expect("a key")
}

/// A node with the given left subtree and entries, each with its record and subtree.
pub(super) fn raw_node(
    blocks: &mut BlockMap,
    left: Option<Cid>,
    entries: &[(&[u8], Cid, Option<Cid>)],
) -> Cid {
    let link = |cid: Option<Cid>| cid.map_or(Data::Null, Data::Link);
    // An entry holds the length it shares with the key before it, and the rest of its key.
    let shared = |index: usize| {
        let (key, _, _) = &entries[index];
        index.checked_sub(1).map_or(0, |before| {
            let before: &[u8] = entries[before].0;
            before
                .iter()
                .zip(key.iter())
                .take_while(|(a, b)| a == b)
                .count()
        })
    };
    let items = entries
        .iter()
        .enumerate()
        .map(|(index, (key, record, right))| {
            let prefix = shared(index);
            let fields = [
                ("p", Data::Integer(i64::try_from(prefix).expect("a length"))),
                ("k", Data::Bytes(key[prefix..].to_vec())),
                ("v", Data::Link(*record)),
                ("t", link(*right)),
            ];
            let fields = fields.map(|(name, value)| (name.to_owned(), value));
            Data::Object(Object::new(fields.into()).expect("an entry"))
        });
    let fields = vec![
        ("l".to_owned(), link(left)),
        ("e".to_owned(), Data::Array(items.collect())),
    ];
    let bytes = Object::new(fields).expect("a node").to_drisl();
    blocks.insert(Codec::Drisl, bytes)
}

#[test]
fn a_known_subtree_that_leaves_its_bounds_is_refused() {
    let [first, _] = steps();
    // The subtree of `middle` that holds `deep` is before it, and then after it. In a
    // new place under `high`, the top node still fits and `deep` does not.
    for (deep, middle, high, before) in [('a', 'm', 'c', true), ('x', 'c', 'm', false)] {
        let mut blocks = BlockMap::default();
        let record = blocks.insert(Codec::Drisl, vec![0xA0]);
        let (deep, middle, high) = (key_at(0, deep), key_at(1, middle), key_at(2, high));
        let inner = raw_node(&mut blocks, None, &[(&deep, record, None)]);
        let (left, right) = if before {
            (Some(inner), None)
        } else {
            (None, Some(inner))
        };
        let known = raw_node(&mut blocks, left, &[(&middle, record, right)]);
        let mut store = Store::new(Index::new(first.did.clone()), Blobs::default(), ROOM);
        store.add(&blocks).expect("room");
        let mut first_commit = first.read().commit.content().clone();
        first_commit.data = known;
        let first_commit = first_commit.sign(first.signature).expect("a commit");
        let mut checkpoint = None;
        let file = segment(|writer| {
            checkpoint = store.checkpoint(&first_commit, writer).ok();
        });
        let read_back = graph(&file).expect("a file");
        let blobs = Blobs::of(&read_back).expect("blobs");
        store
            .published(checkpoint.expect("a checkpoint"), blobs)
            .expect("the store that made it");

        // The known node goes to the other side of `high` from `deep`.
        let mut next_blocks = BlockMap::default();
        let (left, right) = if before {
            (None, Some(known))
        } else {
            (Some(known), None)
        };
        let root = raw_node(&mut next_blocks, left, &[(&high, record, right)]);
        let mut next = first.read().commit.content().clone();
        next.data = root;
        next.rev = "3mzzzzzzzzzz2".parse().expect("a TID");
        let next = next.sign(first.signature).expect("a commit");
        store.add(&next_blocks).expect("room");
        let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
        assert!(matches!(
            store.checkpoint(&next, &mut writer),
            Err(StoreError::Tree(TreeError::Invalid(cid))) if cid == inner
        ));
        assert_eq!(
            writer.into_inner(),
            SegmentWriter::new(Vec::new())
                .expect("a segment")
                .into_inner()
        );
    }
}
