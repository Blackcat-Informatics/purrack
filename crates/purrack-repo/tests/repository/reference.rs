// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A repository that the reference implementation wrote.

use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec, Data, Did, Object, Tid};
use purrack_repo::RecordView;
use purrack_repo::store::{Blobs, Index, Store};
use purrack_repo::{
    BlockMap, Change, CommitError, Draft, Follower, LabelToken, Repository, RepositoryError, Slice,
    Tree, write_repository, write_slice,
};

use super::host::{TERMS, graph, triples};
use super::store::{ROOM, key_at, raw_node, rebuilt, segment};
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

/// The views of `repo`, which must be those of `expected`: each path with its value.
fn checked_views(repo: &Repository, expected: &BTreeMap<String, Object>) -> Vec<RecordView> {
    let views = repo.records().expect("records");
    let content = repo.commit.content();
    let found: Vec<_> = views
        .iter()
        .map(|view| (&view.path, &*view.value))
        .collect();
    assert_eq!(found, expected.iter().collect::<Vec<_>>());
    for view in &views {
        let uri = format!("at://{}/{}", content.did.as_str(), view.path);
        assert_eq!(view.uri.to_string(), uri);
        assert_eq!(
            (view.commit, view.tree_root),
            (*repo.commit.cid(), content.data)
        );
        assert_eq!(view.revision, content.rev);
        assert_eq!(view.record, view.value.cid());
    }
    views
}

/// A repository of two records. The first has links at its top and nested inside
/// objects and arrays, and also ordinary data that only looks like a link. The second
/// is the target of the links. With it come the path and value of each record.
fn linked_repository(first: &Step) -> (Repository, BTreeMap<String, Object>) {
    let mut blocks = BlockMap::default();
    let target = Object::new(vec![(
        "$type".to_owned(),
        Data::String("app.test.target".to_owned()),
    )])
    .expect("an object");
    let target_value = target.clone();
    let target = blocks.insert(Codec::Drisl, target.to_drisl());
    let outside = link_to(b"outside the repository");
    // Image embeds and facets put links in objects inside arrays.
    let embed = Object::new(vec![("image".to_owned(), Data::Link(link_to(b"an image")))])
        .expect("an object");
    let nested = Object::new(vec![
        ("ref".to_owned(), Data::Link(target)),
        (
            "items".to_owned(),
            Data::Array(vec![
                Data::Link(target),
                Data::Link(outside),
                Data::Object(embed),
                Data::Array(vec![Data::Link(link_to(b"a list in a list"))]),
            ]),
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
    let linked_value = linked.clone();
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
    let repo = Repository::read(export.as_slice(), LIMITS).expect("a repository");
    let path = |key: Vec<u8>| String::from_utf8(key).expect("a path");
    let records = [(path(low), linked_value), (path(high), target_value)];
    (repo, records.into())
}

/// A link to the block of these bytes, which the repository need not hold.
fn link_to(bytes: &[u8]) -> Cid {
    Cid::of(Codec::Drisl, bytes)
}

#[test]
fn records_keep_their_identity_apart_from_their_commit() {
    // Each step writes to the one before it. Some carry the whole repository.
    let steps = steps();
    let mut expected = BTreeMap::new();
    let mut whole = 0;
    for step in &steps {
        for (path, record) in &step.writes {
            match record {
                Some(record) => expected.insert(path.clone(), record.clone()),
                None => expected.remove(path),
            };
        }
        if !step.car.is_empty() {
            let views = checked_views(&step.read(), &expected);
            assert!(views.iter().all(|view| view.links.is_empty()));
            whole += 1;
        }
    }
    assert_eq!(whole, 2);

    let (repo, expected) = linked_repository(&steps[0]);
    let views = checked_views(&repo, &expected);
    let [linked, target] = views.as_slice() else {
        panic!("two records, not {}", views.len());
    };
    // The links come in the order of the stored object, and ordinary data adds none.
    assert_eq!(
        *linked.links,
        [
            target.record,
            target.record,
            link_to(b"outside the repository"),
            link_to(b"an image"),
            link_to(b"a list in a list"),
        ]
    );
    assert_eq!(*target.links, []);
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

/// A follower goes through the slices that the other program sent, and its dataset is that
/// of a clean rebuild after each one. A slice that is refused leaves it as it was.
#[test]
fn a_follower_of_the_other_programs_slices_matches_a_clean_rebuild() {
    let steps = steps();
    let mut blocks = BlockMap::default();
    let mut tree = Tree::default();
    steps[0].commit(&mut tree, &mut blocks);
    let mut follower = Follower::new(&steps[0].read()).expect("a start");
    let lines = |fold| triples(&fold);
    for step in &steps[1..] {
        let (changes, commit) = step.commit(&mut tree, &mut blocks);
        let before = follower.clone();
        let mut apply = |slice: &[u8], changes: &[Change], signed: bool| {
            let done = follower.apply(slice, LIMITS, changes, |commit| {
                let checked = step.check(commit, &step.identity);
                if signed {
                    checked
                } else {
                    Err(CommitError::Signature)
                }
            });
            (done, follower.clone())
        };
        let refused = |(done, after): (Result<(), RepositoryError>, Follower)| {
            assert_eq!(after.commit(), before.commit());
            assert!(after.records().eq(before.records()));
            done.expect_err("a refused slice")
        };
        // A change left out, a record left out and a signature that the caller refuses.
        // One commit of the record changes nothing, so it has no change to leave out.
        if let [_, fewer @ ..] = &changes[..] {
            let error = refused(apply(&step.slice, fewer, true));
            assert!(matches!(error, RepositoryError::Tree(_)));
        }
        if let Some(record) = changes.iter().find_map(|change| change.after) {
            let mut parts = blocks_of(&step.slice);
            parts.retain(|(cid, _)| *cid != record);
            let error = refused(apply(&car(step.cid, &parts), &changes, true));
            assert!(matches!(error, RepositoryError::Missing(cid) if cid == record));
        }
        let error = refused(apply(&step.slice, &changes, false));
        assert!(matches!(
            error,
            RepositoryError::Commit(CommitError::Signature)
        ));

        let (done, after) = apply(&step.slice, &changes, true);
        done.expect("an update");
        assert_eq!(*after.commit().cid(), step.cid);
        let whole = write_repository(&commit, &blocks, Vec::new()).expect("a file");
        let whole = Repository::read(whole.as_slice(), LIMITS).expect("a repository");
        assert!(after.records().eq(whole.records().expect("records")));
        // The replay of the snapshot agrees with the follower, and the one before it does not.
        assert!(after.agrees_with(&whole).expect("a replay"));
        assert!(!before.agrees_with(&whole).expect("a replay"));
        // The same commit with an empty tree disagrees: the records are compared, not only the
        // commit. The follower holds records here, so the empty tree is a real difference.
        assert!(after.records().next().is_some());
        let emptied = Repository {
            commit: whole.commit.clone(),
            tree: Tree::default(),
            blocks: whole.blocks.clone(),
        };
        assert!(!after.agrees_with(&emptied).expect("a replay"));
        // A snapshot that lost one record block is an error for every follower, not a
        // disagreement, whether or not its commit is the follower's.
        let lost = whole.records().expect("records")[0].record;
        let mut blocks = BlockMap::default();
        for (cid, bytes) in whole.blocks.iter() {
            if *cid != lost {
                blocks.insert(cid.codec(), bytes.to_vec());
            }
        }
        let damaged = Repository {
            commit: whole.commit.clone(),
            tree: whole.tree.clone(),
            blocks,
        };
        for follower in [&after, &before] {
            let error = follower.agrees_with(&damaged).expect_err("a lost record");
            assert!(matches!(error, RepositoryError::Missing(cid) if cid == lost));
        }
        // The projection of a fresh read, under the same label, is the projection of the follower.
        let first = whole.records().expect("records")[0].path.clone();
        let label = LabelToken {
            source: "moderator",
            subject: &first,
            value: "spam",
            created: 1,
            negated: false,
            expires: None,
        };
        let shown = after
            .project_visible(&TERMS, &[label], 5)
            .expect("a projection");
        let read = whole
            .project_visible(&TERMS, &[label], 5)
            .expect("a projection");
        assert_eq!(triples(&shown), triples(&read));
        assert_eq!(
            lines(
                after
                    .project_selected(&TERMS, |_| true)
                    .expect("a projection")
            ),
            lines(whole.project(&TERMS).expect("a projection"))
        );
    }
}

/// A commit without changes follows any tree equal to its own, so its revision and account
/// decide. The same commit again, an older one and another account's are refused.
#[test]
fn a_follower_refuses_a_commit_that_is_not_later() {
    let first = steps().remove(0).read();
    let mut follower = Follower::new(&first).expect("a start");
    let signed = |change: &dyn Fn(&mut Draft)| {
        let mut content = first.commit.content().clone();
        change(&mut content);
        let commit = content.sign([1; 64]).expect("a commit");
        write_slice(&commit, &[], &first.blocks, Vec::new()).expect("a slice")
    };
    let rev = |micros| Tid::new(micros, 0).expect("a revision");
    let mut apply = |slice: Vec<u8>| follower.apply(slice.as_slice(), LIMITS, &[], |_| Ok(()));
    let again = apply(signed(&|_| ()));
    assert!(matches!(again, Err(RepositoryError::Stale(rev)) if rev == first.commit.content().rev));
    let older = apply(signed(&|content| content.rev = rev(1)));
    assert!(matches!(older, Err(RepositoryError::Stale(found)) if found == rev(1)));
    let other = apply(signed(&|content| {
        content.did = Did::new("did:web:other.test").expect("a DID");
        content.rev = rev(1 << 52);
    }));
    let other_account = CommitError::OtherAccount;
    assert!(matches!(other, Err(RepositoryError::Commit(error)) if error == other_account));
    apply(signed(&|content| content.rev = rev(1 << 52))).expect("a later commit");
}
