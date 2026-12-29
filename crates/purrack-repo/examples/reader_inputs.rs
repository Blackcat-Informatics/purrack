// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Writes the inputs of the independent reader of the repository library.
//!
//! The reader is a separate program, and it is not part of this repository's tests.
//! This example writes its inputs from the fixture of the library. It runs no test.
//!
//! ```text
//! cargo run --locked -p purrack-repo --features reader-inputs --example reader_inputs -- DIR
//! ```
//!
//! `DIR` must be an empty directory, and it is created if it is missing. The output
//! is `DIR/out/`: for each commit N of the fixture, `N.car` (the whole repository),
//! `N.slice.car` (from the second commit on), and `N.proofs`, which holds every proof
//! of that commit. Each proof is preceded by one line, `RKEY present|absent LENGTH`.
//! `orig.car` holds the first commit as the fixture states it. `changed.car` holds the same
//! commit with one bit of its signature changed.
//!
//! Each commit is read again from the GTS file, with empty indexes, before its
//! repository, slice and proofs are written. Only the changes of a slice come from
//! the write of the same commit in memory.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a failed step stops the example"
)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use purrack_atproto::{Cid, Codec, Did, Limits as DataLimits, Object};
use purrack_identity::{Identity, Network, PublicKey};
use purrack_repo::car::{Limits, Reader, Writer};
use purrack_repo::store::{Blobs, Index, Store, StoreError};
use purrack_repo::{
    BlockMap, Blocks, Change, Commit, CommitError, Draft, Repository, Tree, write_proof,
    write_repository, write_slice,
};
use purrdf_gts::v2::{RdfGraph, ReadGraph, ReadLimits, SegmentWriter, read_with_limits};
use purrdf_lex::json::{self, Value};

const LIMITS: Limits = Limits {
    max_block_bytes: 1 << 16,
    max_bytes: 1 << 20,
};
const ROOM: usize = 1 << 20;
/// A key that no commit of the fixture holds, so each commit also gives one absent proof.
const ABSENT: &str = "test.purrack.note/zzz-absent";

/// One commit of the fixture.
struct Step {
    did: Did,
    identity: Identity,
    signer: String,
    digest: String,
    signature: [u8; 64],
    rev: String,
    cid: Cid,
    writes: Vec<(String, Option<Object>)>,
    /// The repository of the commit, as the fixture states it.
    car: Vec<u8>,
}

impl Step {
    /// Accept the one signature that the record names.
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8; 64]) -> bool {
        let digest = Cid::of(Codec::Raw, message);
        let digest = digest.digest().iter().fold(String::new(), |mut out, byte| {
            write!(out, "{byte:02x}").expect("a digit");
            out
        });
        key.to_did_key() == self.signer && digest == self.digest && *signature == self.signature
    }

    fn check(&self, commit: &Commit, identity: &Identity) -> Result<(), CommitError> {
        commit.verify(identity, &|key, message, signature| {
            self.verify(key, message, signature)
        })
    }

    /// Make the writes in `tree`, sign, and return the changes with the commit.
    fn write(
        &self,
        tree: &mut Tree,
        blocks: &dyn Blocks,
        new: &mut BlockMap,
    ) -> (Vec<Change>, Commit) {
        let changes = self.writes.iter().map(|(path, record)| Change {
            key: path.as_bytes().into(),
            before: tree.get(path.as_bytes(), blocks).expect("a tree"),
            after: record
                .as_ref()
                .map(|record| new.insert(Codec::Drisl, record.to_drisl())),
        });
        let changes: Vec<_> = changes.collect();
        tree.apply(changes.clone(), blocks).expect("the changes");
        let draft = Draft {
            did: self.did.clone(),
            data: tree.save(new).expect("a tree"),
            rev: self.rev.parse().expect("a TID"),
            prev: None,
        };
        (changes, draft.sign(self.signature).expect("a commit"))
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().chunks(2).map(|pair| {
        let pair = std::str::from_utf8(pair).expect("digits");
        u8::from_str_radix(pair, 16).expect("a byte")
    });
    digits.collect()
}

fn read_steps(record: &str) -> Vec<Step> {
    let record = json::read(record).expect("JSON");
    let field = |value: &Value, name| {
        let object = value.as_object().expect("an object");
        object.get(name).expect(name).clone()
    };
    let text = |value: &Value, name| field(value, name).as_str().expect(name).to_owned();
    let did = Did::new(text(&record, "did")).expect("a DID");
    let commits = field(&record, "commits");
    commits
        .as_array()
        .expect("commits")
        .iter()
        .map(|step| {
            let document = json::write_compact(&field(step, "document"));
            let writes = field(step, "writes");
            let writes = writes.as_array().expect("writes").iter().map(|write| {
                let record = match field(write, "record") {
                    Value::Null => None,
                    record => {
                        let record = json::write_compact(&record);
                        Some(Object::from_json(&record, DataLimits::DEFAULT).expect("a record"))
                    }
                };
                (text(write, "path"), record)
            });
            Step {
                did: did.clone(),
                identity: Identity::from_document(&did, &document, Network::Development)
                    .expect("a document"),
                signer: text(step, "signer"),
                digest: text(step, "messageSha256"),
                signature: unhex(&text(step, "signature"))
                    .try_into()
                    .expect("64 bytes"),
                rev: text(step, "rev"),
                cid: text(step, "commit").parse().expect("a CID"),
                writes: writes.collect(),
                car: step
                    .as_object()
                    .and_then(|object| object.get("car"))
                    .and_then(Value::as_str)
                    .map_or_else(Vec::new, unhex),
            }
        })
        .collect()
}

fn blocks_of(car: &[u8]) -> Vec<(Cid, Vec<u8>)> {
    let reader = Reader::new(car, LIMITS).expect("a header");
    reader.collect::<Result<_, _>>().expect("blocks")
}

fn car(root: Cid, blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), &[root]).expect("a header");
    for (cid, bytes) in blocks {
        writer.write(cid, bytes).expect("a block");
    }
    writer.into_inner()
}

/// One segment that ends with a GTS commit.
fn segment(write: impl FnOnce(&mut SegmentWriter<Vec<u8>>)) -> Vec<u8> {
    let mut writer = SegmentWriter::new(Vec::new()).expect("a segment");
    write(&mut writer);
    writer.add_commit().expect("a commit");
    writer.into_inner()
}

fn graph(file: &[u8]) -> RdfGraph<'_> {
    match read_with_limits(file, ReadLimits::default()) {
        Ok(ReadGraph::Second(graph)) => graph,
        Ok(_) => panic!("a file of another generation"),
        Err(error) => panic!("{error}"),
    }
}

fn holds(steps: &[Step], commit: &Commit) -> bool {
    steps
        .iter()
        .any(|step| step.check(commit, &step.identity).is_ok())
}

/// The index of the account of `steps`, built from the file alone.
fn rebuilt(blobs: &Blobs<'_>, steps: &[Step]) -> Result<Index, StoreError> {
    let mut indexes = Index::rebuild(blobs, &|commit| holds(steps, commit))?;
    indexes.remove(&steps[0].did).expect("the account")
}

fn main() {
    let dir = PathBuf::from(std::env::args_os().nth(1).expect("a directory"));
    let out = dir.join("out");
    std::fs::create_dir_all(&out).expect("a directory");
    let steps = read_steps(include_str!("../tests/fixture/reference.json"));
    let first = &steps[0];

    std::fs::write(out.join("orig.car"), &first.car).expect("a write");
    let blocks = blocks_of(&first.car);
    let mut flipped = Vec::with_capacity(blocks.len());
    let mut root = None;
    for (cid, bytes) in blocks {
        if cid != first.cid {
            flipped.push((cid, bytes));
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
        flipped.push((cid, bytes));
    }
    let root = root.expect("the commit is in the file");
    std::fs::write(out.join("changed.car"), car(root, &flipped)).expect("a write");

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
            let read = graph(&file);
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
        let read = graph(&file);
        let blobs = Blobs::of(&read).expect("blobs");
        let found = rebuilt(&blobs, &steps).expect("an index");
        let head = found.head().expect("a commit").clone();
        assert_eq!(*head.cid(), step.cid);
        let store = Store::new(found, blobs, ROOM);
        let car = write_repository(&head, &store, Vec::new()).expect("a repository");
        std::fs::write(out.join(format!("{index}.car")), car).expect("a write");
        if index > 0 {
            let slice = write_slice(&head, &changes, &store, Vec::new()).expect("a slice");
            std::fs::write(out.join(format!("{index}.slice.car")), slice).expect("a write");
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
        std::fs::write(out.join(format!("{index}.proofs")), proofs).expect("a write");
    }
}
