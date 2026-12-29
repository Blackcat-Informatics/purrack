// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The tree against the interoperability cases of the protocol and against a
//! plain map.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a failed step fails its test"
)]

use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Codec, Data, Object};
use purrack_repo::tree::{MAX_ENTRIES, MAX_KEY_BYTES, depth};
use purrack_repo::{BlockMap, Blocks as _, Change, Tree, TreeError};
use purrdf_lex::json::{self, Value};

/// The record of the cases.
const LEAF: &str = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454";

fn cid(text: &str) -> Cid {
    text.parse().expect("a CID")
}

fn record(number: usize) -> Cid {
    Cid::of(Codec::Drisl, &number.to_le_bytes())
}

/// Different numbers in an order without a pattern.
fn shuffled(count: usize) -> impl Iterator<Item = usize> + Clone {
    assert!(count < 7919);
    (0..7919)
        .map(|step| step * 3571 % 7919)
        .filter(move |number| *number < count)
}

fn key(number: usize) -> String {
    format!("com.cat.note/{number:05}")
}

fn tree(keys: &[&str]) -> (Tree, BlockMap) {
    let mut tree = Tree::default();
    let mut blocks = BlockMap::default();
    for key in keys {
        let before = tree.insert(key.as_bytes(), cid(LEAF), &blocks);
        assert_eq!(before, Ok(None), "{key}");
    }
    tree.save(&mut blocks).expect("a tree");
    (tree, blocks)
}

fn root(tree: &Tree) -> String {
    let saved = tree.clone().save(&mut BlockMap::default());
    saved.expect("a tree").to_string()
}

fn cases(text: &str) -> Vec<Value> {
    let Ok(Value::Array(ref mut cases)) = json::read(text) else {
        panic!("the cases are no array")
    };
    assert_ne!(cases.len(), 0);
    std::mem::take(cases)
}

fn field<'a>(case: &'a Value, name: &str) -> &'a Value {
    case.as_object()
        .and_then(|case| case.get(name))
        .expect(name)
}

fn texts<'a>(case: &'a Value, name: &str) -> Vec<&'a str> {
    let items = field(case, name).as_array().expect(name);
    items.iter().filter_map(Value::as_str).collect()
}

#[test]
fn keys_have_the_depths_of_the_cases() {
    for case in cases(include_str!("interop/mst/key_heights.json")) {
        let key = field(&case, "key").as_str().expect("a key");
        let height = field(&case, "height").as_u64();
        assert_eq!(Some(u64::from(depth(key.as_bytes()))), height, "{key}");
    }
}

#[test]
fn small_trees_have_the_roots_of_the_reference() {
    // From packages/repo/tests/mst.test.ts of the reference implementation.
    let leaf = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454";
    assert_eq!(leaf, LEAF);
    for (keys, expected) in [
        (
            &[][..],
            "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        ),
        (
            &["com.example.record/3jqfcqzm3fo2j"],
            "bafyreibj4lsc3aqnrvphp5xmrnfoorvru4wynt6lwidqbm2623a6tatzdu",
        ),
        (
            &["com.example.record/3jqfcqzm3fx2j"],
            "bafyreih7wfei65pxzhauoibu3ls7jgmkju4bspy4t2ha2qdjnzqvoy33ai",
        ),
    ] {
        assert_eq!(root(&tree(keys).0), expected, "{keys:?}");
    }
}

#[test]
fn commit_proofs_hold_what_the_inversion_of_a_change_needs() {
    for case in cases(include_str!("interop/firehose/commit-proof-fixtures.json")) {
        let comment = field(&case, "comment").as_str().expect("a comment");
        let expect = |tree: &Tree, name| {
            let expected = field(&case, name).as_str().expect(name);
            assert_eq!(root(tree), expected, "{comment}: {name}");
        };
        let leaf = Some(cid(LEAF));
        let change = |key: &&str, before, after| Change {
            key: key.as_bytes().into(),
            before,
            after,
        };
        let adds = texts(&case, "adds");
        let dels = texts(&case, "dels");
        let changes = adds.iter().map(|key| change(key, None, leaf));
        let changes: Vec<_> = changes
            .chain(dels.iter().map(|key| change(key, leaf, None)))
            .collect();

        let (before, mut blocks) = tree(&texts(&case, "keys"));
        expect(&before, "rootBeforeCommit");
        let mut after = before.clone();
        after.apply(changes.clone(), &blocks).expect("the changes");
        let top = after.save(&mut blocks).expect("a tree");
        expect(&after, "rootAfterCommit");
        let mut found = before.changes(&after, &blocks).expect("the changes");
        let mut stated = changes.clone();
        stated.sort_by(|a, b| a.key.cmp(&b.key));
        found.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(found, stated, "{comment}");

        let mut slice = BlockMap::default();
        for change in &changes {
            for node in after.proof(&change.key, &blocks).expect("a proof") {
                let bytes = blocks.block(&node).expect("a node").into_owned();
                assert_eq!(slice.insert(Codec::Drisl, bytes), node);
            }
        }
        for node in texts(&case, "blocksInProof") {
            assert!(slice.block(&cid(node)).is_some(), "{comment}: {node}");
        }
        // The slice alone gives the tree before, in both orders.
        let mut inverse: Vec<_> = changes.into_iter().map(Change::inverse).collect();
        for _ in 0..2 {
            let mut partial = Tree::open(&top, &slice).expect("a tree");
            partial.apply(inverse.clone(), &slice).expect(comment);
            expect(&partial, "rootBeforeCommit");
            inverse.reverse();
        }
        // A change that is left out shows.
        if inverse.len() > 1 {
            let mut partial = Tree::open(&top, &slice).expect("a tree");
            partial.apply(inverse.pop(), &slice).expect(comment);
            assert_ne!(root(&partial), root(&before), "{comment}");
        }
    }
}

#[test]
fn a_tree_is_the_same_map_after_any_history() {
    const COUNT: usize = 1200;
    let mut blocks = BlockMap::default();
    let mut map = BTreeMap::new();
    let mut tree = Tree::default();
    for (step, number) in shuffled(COUNT).enumerate() {
        assert_eq!(
            tree.insert(key(number).as_bytes(), record(number), &blocks),
            Ok(None)
        );
        map.insert(key(number).into_bytes(), record(number));
        if step % 100 == 0 {
            // Read the nodes back from their bytes.
            let top = tree.save(&mut blocks).expect("a tree");
            tree = Tree::open(&top, &blocks).expect("a tree");
        }
    }
    let read = |tree: &Tree, start: &str, blocks: &BlockMap| {
        let entries = tree.entries(start.as_bytes(), blocks);
        let entries = entries.map(|entry| entry.map(|(key, record)| (key.to_vec(), record)));
        entries.collect::<Result<Vec<_>, _>>().expect("a tree")
    };
    let expected = |start: &str| {
        let range = map.range(start.as_bytes().to_vec()..);
        range
            .map(|(key, record)| (key.clone(), *record))
            .collect::<Vec<_>>()
    };
    for start in ["", &key(500), "com.cat.note/00500a", "z"] {
        assert_eq!(read(&tree, start, &blocks), expected(start), "{start}");
    }

    // An edit of every third key and a deletion of the rest.
    let full = tree.clone();
    for number in shuffled(COUNT) {
        let name = key(number);
        let name = name.as_bytes();
        if number % 3 == 0 {
            let edited = tree.insert(name, record(number + COUNT), &blocks);
            assert_eq!(edited, Ok(Some(record(number))));
            map.insert(name.to_vec(), record(number + COUNT));
        } else {
            assert_eq!(tree.remove(name, &blocks), Ok(Some(record(number))));
            assert_eq!(tree.remove(name, &blocks), Ok(None));
            map.remove(name);
        }
    }
    let mut fresh = Tree::default();
    for (key, record) in map.iter().rev() {
        fresh.insert(key, *record, &blocks).expect("a tree");
    }
    assert_eq!(root(&tree), root(&fresh));
    let changes = full.changes(&tree, &blocks).expect("the changes");
    assert_eq!(changes.len(), COUNT);
    let mut back = tree.clone();
    back.apply(changes.into_iter().map(Change::inverse), &blocks)
        .expect("the changes");
    assert_eq!(root(&back), root(&full));

    for key in map.keys() {
        tree.remove(key, &blocks).expect("a tree");
    }
    assert_eq!(root(&tree), root(&Tree::default()));
}

#[test]
fn the_slice_of_any_batch_of_changes_inverts_in_any_order() {
    const COUNT: usize = 600;
    let mut blocks = BlockMap::default();
    let mut tree = Tree::default();
    for number in (0..COUNT).step_by(2) {
        tree.insert(key(number).as_bytes(), record(number), &blocks)
            .expect("a tree");
    }
    let mut numbers = shuffled(COUNT).cycle();
    for size in (1..12).cycle().take(300) {
        let top = tree.save(&mut blocks).expect("a tree");
        let mut after = tree.clone();
        for number in numbers.by_ref().take(size) {
            let name = key(number);
            if after
                .remove(name.as_bytes(), &blocks)
                .expect("a tree")
                .is_none()
            {
                after
                    .insert(name.as_bytes(), record(number), &blocks)
                    .expect("a tree");
            }
        }
        let mut new = BlockMap::default();
        let after_top = after.save(&mut new).expect("a tree");
        for (_, bytes) in new.iter() {
            blocks.insert(Codec::Drisl, bytes.to_vec());
        }
        let changes = tree.changes(&after, &blocks).expect("the changes");
        let mut slice = BlockMap::default();
        for change in &changes {
            for node in after.proof(&change.key, &blocks).expect("a proof") {
                slice.insert(
                    Codec::Drisl,
                    blocks.block(&node).expect("a node").into_owned(),
                );
            }
        }
        // Each node that the tree before lacks is in the slice.
        let old: BTreeSet<_> = tree
            .contents(&blocks)
            .map(|cid| cid.expect("a tree"))
            .collect();
        for (node, _) in new.iter().filter(|(node, _)| !old.contains(node)) {
            assert!(slice.block(node).is_some(), "{node}");
        }
        for turn in 0..changes.len() {
            let mut inverse: Vec<_> = changes.iter().cloned().map(Change::inverse).collect();
            inverse.rotate_left(turn);
            if turn % 2 == 0 {
                inverse.reverse();
            }
            let mut partial = Tree::open(&after_top, &slice).expect("a tree");
            partial
                .apply(inverse, &slice)
                .expect("a slice that suffices");
            assert_eq!(root(&partial), top.to_string());
        }
        tree = after;
    }
}

#[test]
fn a_proof_shows_a_record_or_its_absence_and_nothing_more() {
    let keys: Vec<_> = (0..400).step_by(2).map(key).collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let (mut full, mut blocks) = tree(&keys);
    let top = full.save(&mut blocks).expect("a tree");
    let mut unknown = 0;
    for number in [0, 1, 200, 201, 398, 399] {
        let name = key(number);
        let mut proof = BlockMap::default();
        for node in full.proof(name.as_bytes(), &blocks).expect("a proof") {
            proof.insert(
                Codec::Drisl,
                blocks.block(&node).expect("a node").into_owned(),
            );
        }
        assert!(proof.len() < blocks.len() / 2);
        let reader = Tree::open(&top, &proof).expect("a tree");
        let expected = (number % 2 == 0).then(|| cid(LEAF));
        assert_eq!(reader.get(name.as_bytes(), &proof), Ok(expected), "{name}");
        // A key outside of the proof is unknown and not absent.
        for other in (0..400).map(key) {
            match reader.get(other.as_bytes(), &proof) {
                Ok(found) => assert_eq!(Ok(found), full.get(other.as_bytes(), &blocks)),
                Err(TreeError::Missing(_)) => unknown += 1,
                Err(error) => panic!("{error}"),
            }
        }
    }
    assert!(unknown > 1000, "{unknown}");
}

/// The bytes of a node with these entries: the shared length, the rest of the
/// key and the subtree after it.
fn node(left: Option<Cid>, entries: &[(i64, &str, Option<Cid>)]) -> Object {
    let object = |fields: Vec<(&str, Data)>| {
        let fields = fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value));
        Object::new(fields.collect()).expect("an object")
    };
    let link = |cid: Option<Cid>| cid.map_or(Data::Null, Data::Link);
    let entries = entries.iter().map(|(shared, rest, right)| {
        Data::Object(object(vec![
            ("p", Data::Integer(*shared)),
            ("k", Data::Bytes(rest.as_bytes().to_vec())),
            ("v", Data::Link(cid(LEAF))),
            ("t", link(*right)),
        ]))
    });
    object(vec![
        ("l", link(left)),
        ("e", Data::Array(entries.collect())),
    ])
}

#[test]
fn a_node_that_breaks_a_rule_is_refused() {
    // Depths: "blue" has 1, "asdf" and "2653ae71" have 0.
    let mut blocks = BlockMap::default();
    let mut add = |object: &Object| blocks.insert(Codec::Drisl, object.to_drisl());
    let empty = add(&node(None, &[]));
    let low = add(&node(None, &[(0, "2653ae71", None)]));
    let asdf = add(&node(None, &[(0, "asdf", None)]));
    let good = add(&node(Some(asdf), &[(0, "blue", None)]));
    let tops = [
        // The top is empty and has a subtree.
        node(Some(low), &[]),
        // The keys do not ascend, or repeat.
        node(None, &[(0, "asdf", None), (0, "2653ae71", None)]),
        node(None, &[(0, "asdf", None), (4, "", None)]),
        // The shared part is too short, too long, or negative.
        node(None, &[(0, "asdf", None), (0, "asdfgh", None)]),
        node(None, &[(1, "asdf", None)]),
        node(None, &[(-1, "asdf", None)]),
        // Keys of two layers in one node, and a subtree below layer zero.
        node(None, &[(0, "asdf", None), (0, "blue", None)]),
        node(Some(low), &[(0, "asdf", None)]),
        node(None, &[(0, "", None)]),
    ];
    let tops: Vec<_> = tops.iter().map(&mut add).collect();
    let deep = [
        // The subtree holds nothing, stands on the wrong side, or belongs to
        // another layer.
        node(Some(empty), &[(0, "blue", None)]),
        node(None, &[(0, "blue", Some(asdf))]),
        node(Some(good), &[(0, "blue", None)]),
    ];
    let deep: Vec<_> = deep.iter().map(&mut add).collect();

    for top in tops {
        assert_eq!(
            Tree::open(&top, &blocks).err(),
            Some(TreeError::Invalid(top))
        );
    }
    for top in deep {
        let tree = Tree::open(&top, &blocks).expect("a top node");
        let read = tree.entries(&[], &blocks).collect::<Result<Vec<_>, _>>();
        assert!(matches!(read, Err(TreeError::Invalid(_))), "{read:?}");
    }
    let tree = Tree::open(&good, &blocks).expect("a tree");
    assert_eq!(tree.entries(&[], &blocks).flatten().count(), 2);

    // A field too many.
    let mut fields = node(None, &[]).into_entries();
    fields.push(("x".to_owned(), Data::Null));
    let extra = Object::new(fields).expect("an object");
    let extra = blocks.insert(Codec::Drisl, extra.to_drisl());
    assert_eq!(
        Tree::open(&extra, &blocks).err(),
        Some(TreeError::Invalid(extra))
    );
}

#[test]
fn a_failed_operation_leaves_the_tree_as_it_was() {
    let keys: Vec<_> = (0..200).map(key).collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let (mut full, mut blocks) = tree(&keys);
    let top = full.save(&mut blocks).expect("a tree");
    let mut alone = BlockMap::default();
    alone.insert(
        Codec::Drisl,
        blocks.block(&top).expect("a node").into_owned(),
    );

    let mut partial = Tree::open(&top, &alone).expect("a tree");
    let before = root(&partial);
    let mut failures = 0;
    for name in &keys {
        if partial.remove(name.as_bytes(), &alone).is_err() {
            failures += 1;
            assert_eq!(root(&partial), before, "{name}");
        } else {
            partial = Tree::open(&top, &alone).expect("a tree");
        }
    }
    assert!(failures > 100, "{failures}");
    let wrong = Change {
        key: keys[0].as_bytes().into(),
        before: None,
        after: Some(record(1)),
    };
    assert_eq!(full.apply([wrong], &blocks), Err(TreeError::Conflict));
    assert_eq!(root(&full), top.to_string());
    let long = vec![b'a'; MAX_KEY_BYTES + 1];
    for key in [&[][..], &long] {
        assert_eq!(full.insert(key, record(1), &blocks), Err(TreeError::Key));
    }
}

#[test]
fn a_node_has_a_limited_number_of_entries() {
    let keys = (0..).map(key).filter(|key| depth(key.as_bytes()) == 0);
    let keys: Vec<_> = keys.take(MAX_ENTRIES + 1).collect();
    let mut blocks = BlockMap::default();
    let mut tree = Tree::default();
    for (count, key) in keys.iter().enumerate() {
        let result = tree.insert(key.as_bytes(), cid(LEAF), &blocks);
        let expected = if count < MAX_ENTRIES {
            Ok(None)
        } else {
            Err(TreeError::TooWide)
        };
        assert_eq!(result, expected);
    }
    for count in [MAX_ENTRIES, MAX_ENTRIES + 1] {
        let mut before = "";
        let entries = keys[..count].iter().map(|key| {
            let shared = before
                .bytes()
                .zip(key.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            before = key;
            (
                i64::try_from(shared).expect("a length"),
                key.get(shared..).expect("ASCII"),
                None,
            )
        });
        let entries: Vec<_> = entries.collect();
        let top = blocks.insert(Codec::Drisl, node(None, &entries).to_drisl());
        let expected = (count > MAX_ENTRIES).then_some(TreeError::Invalid(top));
        assert_eq!(Tree::open(&top, &blocks).err(), expected);
    }
}

#[test]
fn the_inversion_refuses_a_subtree_on_the_wrong_side() {
    let layer = |layer, from| {
        let keys = (from..).map(|number| (number, key(number)));
        let mut keys = keys.filter(|(_, key)| depth(key.as_bytes()) == layer);
        keys.next().expect("a key")
    };
    let (number, created) = layer(1, 0);
    let (number, moved) = layer(0, number + 1);
    let (_, last) = layer(1, number + 1);
    let mut blocks = BlockMap::default();
    let mut add = |left, entries: &[(i64, &str, Option<Cid>)]| {
        blocks.insert(Codec::Drisl, node(left, entries).to_drisl())
    };
    let shared = |a: &str, b: &str| {
        let shared = a.bytes().zip(b.bytes()).take_while(|(a, b)| a == b).count();
        i64::try_from(shared).expect("a length")
    };
    let subtree = add(None, &[(0, &moved, None)]);
    let start = shared(&created, &last);
    let rest = last.get(usize::try_from(start).expect("a length")..);
    let rest = rest.expect("ASCII");
    // The new key stands behind the subtree, whose key is the greater one.
    let cases = [
        (subtree, add(Some(subtree), &[(0, &created, None)])),
        (
            add(Some(subtree), &[(0, &last, None)]),
            add(Some(subtree), &[(0, &created, None), (start, rest, None)]),
        ),
        (
            add(Some(subtree), &[(0, &last, None)]),
            add(None, &[(0, &created, Some(subtree)), (start, rest, None)]),
        ),
    ];
    for (index, (before, after)) in cases.into_iter().enumerate() {
        let mut tree = Tree::open(&after, &blocks).expect("a top node");
        let change = Change {
            key: created.as_bytes().into(),
            before: Some(cid(LEAF)),
            after: None,
        };
        let result = tree.apply([change], &blocks);
        // The last case has the subtree on its right side.
        if index < 2 {
            assert_eq!(result, Err(TreeError::Invalid(subtree)), "{index}");
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(root(&tree), before.to_string());
        }
    }
}
