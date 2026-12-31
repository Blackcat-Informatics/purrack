// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Commits and CAR files against a repository that another program wrote.
//!
//! `tools/repository_fixture.py` writes the record with an encoder, a tree
//! builder and ECDSA of its own. This crate has no ECDSA, so the record also
//! names the key, the message and the signature that belong together.
//!
//! `tools/reference_repository.mjs` writes a second one with the reference
//! implementation of the protocol.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a failed step fails its test"
)]

mod reference;
mod store;

use std::fmt::Write as _;

use purrack_atproto::{Cid, Codec, Data, Did, Limits as DataLimits, Object};
use purrack_identity::{
    Identity, Network, PublicKey, Purpose, SecretKey, SignError, verify_signature,
};
use purrack_repo::car::{CarError, Limits, Reader, Writer};
use purrack_repo::{
    BlockMap, Blocks, Change, Commit, CommitError, Draft, Proof, Repository, RepositoryError,
    Slice, Tree, TreeError, read_path, write_proof, write_repository, write_slice,
};
use purrdf_lex::json::{self, Value};

const LIMITS: Limits = Limits {
    max_block_bytes: 1 << 16,
    max_bytes: 1 << 20,
};

/// One commit of the record.
struct Step {
    did: Did,
    identity: Identity,
    signer: String,
    digest: String,
    signature: [u8; 64],
    rev: String,
    data: Cid,
    cid: Cid,
    writes: Vec<(String, Option<Object>)>,
    records: u64,
    /// The whole repository, or nothing if the record leaves it out.
    car: Vec<u8>,
    /// What a server sent of this commit to its subscribers.
    slice: Vec<u8>,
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
    let file = |step: &Value, name| {
        let step = step.as_object().expect("an object");
        let file = step.get(name).and_then(Value::as_str);
        file.map_or_default(unhex)
    };
    let did = Did::new(text(&record, "did")).expect("a DID");
    let commits = field(&record, "commits");
    let steps = commits.as_array().expect("commits").iter().map(|step| {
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
            data: text(step, "data").parse().expect("a CID"),
            cid: text(step, "commit").parse().expect("a CID"),
            writes: writes.collect(),
            records: field(step, "records").as_u64().expect("a number"),
            car: file(step, "car"),
            slice: file(step, "slice"),
        }
    });
    steps.collect()
}

fn steps() -> [Step; 2] {
    let steps = read_steps(include_str!("../fixture/repository.json"));
    steps.try_into().unwrap_or_else(|_| panic!("two commits"))
}

impl Step {
    fn read(&self) -> Repository {
        Repository::read(self.car.as_slice(), LIMITS).expect("a repository")
    }

    /// Accept a signature that holds, if it is the one that the record names.
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8; 64]) -> bool {
        let digest = Cid::of(Codec::Raw, message);
        let digest = digest.digest().iter().fold(String::new(), |mut out, byte| {
            write!(out, "{byte:02x}").expect("a digit");
            out
        });
        verify_signature(key, message, signature)
            && key.to_did_key() == self.signer
            && digest == self.digest
            && *signature == self.signature
    }

    fn check(&self, commit: &Commit, identity: &Identity) -> Result<(), CommitError> {
        commit.verify(identity, &|key, message, signature| {
            self.verify(key, message, signature)
        })
    }

    /// Make the writes in `tree`, sign, and return the changes with the commit.
    fn commit(&self, tree: &mut Tree, blocks: &mut BlockMap) -> (Vec<Change>, Commit) {
        let mut new = BlockMap::default();
        let made = self.write(tree, blocks, &mut new);
        for (cid, bytes) in new.iter() {
            blocks.insert(cid.codec(), bytes.to_vec());
        }
        made
    }

    /// The same over any source, with the new blocks apart.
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

#[test]
fn the_same_writes_give_the_bytes_of_the_other_program() {
    let mut tree = Tree::default();
    let mut blocks = BlockMap::default();
    for step in steps() {
        let (_, commit) = step.commit(&mut tree, &mut blocks);
        assert_eq!(commit.content().data, step.data);
        assert_eq!(*commit.cid(), step.cid);
        assert_eq!(step.check(&commit, &step.identity), Ok(()));
        let car = write_repository(&commit, &blocks, Vec::new()).expect("a file");
        assert!(car == step.car, "the files differ");

        let read = step.read();
        assert_eq!(read.commit, commit);
        let entries = read.tree.entries(&[], &read.blocks);
        assert_eq!(entries.flatten().count() as u64, step.records);
    }
}

#[test]
fn a_commit_holds_only_for_its_account_and_present_key() {
    let [first, second] = steps();
    let commit = first.read().commit;
    assert_eq!(first.check(&commit, &first.identity), Ok(()));
    // The account has another key after the move.
    assert_eq!(
        first.check(&commit, &second.identity),
        Err(CommitError::Signature)
    );
    let other = |document| {
        let did = Did::new("did:web:cat.test").expect("a DID");
        Identity::from_document(&did, document, Network::Development).expect("a document")
    };
    assert_eq!(
        first.check(&commit, &other(r#"{"id": "did:web:cat.test"}"#)),
        Err(CommitError::OtherAccount)
    );
    let bare = format!(r#"{{"id": "{}"}}"#, first.did);
    let bare = Identity::from_document(&first.did, &bare, Network::Development);
    assert_eq!(
        first.check(&commit, &bare.expect("a document")),
        Err(CommitError::NoSigningKey)
    );

    // The host signs only with a key that serves commits.
    let sign = |purpose| {
        let key = Held(first.signature, purpose);
        commit.content().clone().sign_with(&key)
    };
    assert_eq!(sign(Purpose::Commit).as_ref(), Ok(&commit));
    let refused = SignError::Purpose(Purpose::Commit);
    assert_eq!(sign(Purpose::PlcOperation), Err(CommitError::Sign(refused)));

    // The other half of s, which any holder of a signature can compute, is
    // refused even if the caller accepts it.
    let mut signature = first.signature;
    signature[32] |= 0x80;
    let upper = commit.content().clone().sign(signature).expect("a commit");
    assert_eq!(
        upper.verify(&first.identity, &|_, _, _| true),
        Err(CommitError::Signature)
    );
}

/// A key of the host that gives this signature, for one purpose.
struct Held([u8; 64], Purpose);

impl SecretKey for Held {
    fn public_key(&self) -> PublicKey {
        let key = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";
        key.parse().expect("a key")
    }

    fn sign(&self, purpose: Purpose, _: &[u8]) -> Result<[u8; 64], SignError> {
        let served = purpose == self.1;
        served.then_some(self.0).ok_or(SignError::Purpose(purpose))
    }
}

#[test]
fn a_commit_with_a_wrong_field_is_refused() {
    let [step, _] = steps();
    let commit = step.read().commit;
    let fields = || {
        let object = Object::from_drisl(commit.bytes(), DataLimits::DEFAULT);
        object.expect("an object").into_entries()
    };
    let read = |fields| {
        let object = Object::new(fields).expect("an object");
        Commit::from_bytes(&object.to_drisl())
    };
    assert_eq!(read(fields()), Ok(commit.clone()));
    for (name, wrong) in [
        ("did", Data::String("tom.test".to_owned())),
        ("version", Data::Integer(2)),
        ("data", Data::Link(Cid::of(Codec::Raw, b""))),
        ("rev", Data::String("now".to_owned())),
        ("prev", Data::Bool(false)),
        ("sig", Data::Bytes(vec![1; 63])),
    ] {
        let expected = Err(CommitError::Field(name.to_owned()));
        let mut changed = fields();
        changed.retain(|(field, _)| field != name);
        assert_eq!(read(changed.clone()), expected, "{name} is missing");
        changed.push((name.to_owned(), wrong));
        assert_eq!(read(changed), expected, "{name} is wrong");
    }
    let mut more = fields();
    more.push(("more".to_owned(), Data::Null));
    assert_eq!(read(more), Err(CommitError::Field("more".to_owned())));

    let mut linked = commit.content().clone();
    linked.prev = Some(*commit.cid());
    let linked = linked.sign(step.signature).expect("a commit");
    assert_eq!(Commit::from_bytes(linked.bytes()), Ok(linked));
}

#[test]
fn order_repeats_and_strange_blocks_do_not_matter() {
    let [step, other] = steps();
    let expected = step.read();
    let mut blocks = blocks_of(&step.car);
    blocks.reverse();
    let twice = blocks.clone();
    // Records of a later state must not come back through an import.
    let strange = blocks_of(&other.car);
    blocks.extend(strange.iter().cloned().chain(twice));
    let read = Repository::read(car(step.cid, &blocks).as_slice(), LIMITS).expect("a file");
    assert_eq!(read.commit, expected.commit);
    assert_eq!(read.blocks, expected.blocks);
    assert_eq!(read.blocks.len(), blocks_of(&step.car).len());
}

#[test]
fn a_file_without_a_part_of_the_repository_is_refused() {
    let [step, _] = steps();
    let blocks = blocks_of(&step.car);
    for left_out in 0..blocks.len() {
        let mut part = blocks.clone();
        let (cid, _) = part.remove(left_out);
        match Repository::read(car(step.cid, &part).as_slice(), LIMITS) {
            Err(
                RepositoryError::Missing(missing)
                | RepositoryError::Tree(TreeError::Missing(missing)),
            ) => assert_eq!(missing, cid),
            other => panic!("{other:?}"),
        }
    }
    let none = Writer::new(Vec::new(), &[]).expect("a header").into_inner();
    let read = Repository::read(none.as_slice(), LIMITS);
    assert!(matches!(read, Err(RepositoryError::NoRoot)));
    // The first root is no commit.
    let read = Repository::read(car(step.data, &blocks).as_slice(), LIMITS);
    assert!(matches!(read, Err(RepositoryError::Commit(_))));
}

#[test]
fn a_tree_with_a_wrong_path_or_record_is_no_repository() {
    let [step, _] = steps();
    let read = |path: &str, codec, record: &[u8]| {
        let mut blocks = BlockMap::default();
        let record = blocks.insert(codec, record.to_vec());
        let mut tree = Tree::default();
        tree.insert(path.as_bytes(), record, &blocks)
            .expect("a tree");
        let mut draft = step.read().commit.content().clone();
        draft.data = tree.save(&mut blocks).expect("a tree");
        let commit = draft.sign(step.signature).expect("a commit");
        let file = write_repository(&commit, &blocks, Vec::new()).expect("a file");
        Repository::read(file.as_slice(), LIMITS)
    };
    let (path, record) = ("test.purrack.note/1", b"\xa0");
    assert!(read(path, Codec::Drisl, record).is_ok());
    for path in [
        "test.purrack.note",
        "note/1",
        "Test.purrack.note/1",
        "test.purrack.note/",
        "test.purrack.note/1/2",
        "test.purrack.note/..",
    ] {
        assert_eq!(read_path(path.as_bytes()), None, "{path}");
        let read = read(path, Codec::Drisl, record);
        assert!(matches!(read, Err(RepositoryError::Path(_))), "{path}");
    }
    for (codec, record) in [(Codec::Drisl, &b"\x00"[..]), (Codec::Raw, b"\xa0")] {
        let read = read(path, codec, record);
        assert!(matches!(read, Err(RepositoryError::Record(_))));
    }
}

#[test]
fn a_slice_shows_exactly_the_stated_changes() {
    let [first, second] = steps();
    let before = first.read();
    let mut tree = before.tree.clone();
    let mut blocks = before.blocks.clone();
    let (changes, commit) = second.commit(&mut tree, &mut blocks);
    let mut file = write_slice(&commit, &changes, &blocks, Vec::new()).expect("a slice");
    assert!(file.len() < second.car.len());

    // A block that has no part in the change.
    let strange = blocks_of(&car(
        second.cid,
        &[(Cid::of(Codec::Raw, b"x"), b"x".to_vec())],
    ));
    let end = car(second.cid, &[]).len();
    file.extend_from_slice(&car(second.cid, &strange)[end..]);

    let read =
        |changes: &[Change], before: &Cid| Slice::read(file.as_slice(), LIMITS, before, changes);
    let slice = read(&changes, &first.data).expect("a slice");
    assert_eq!(slice.commit, commit);
    assert!(slice.blocks.block(&strange[0].0).is_none());
    // With the blocks of the tree before, the slice gives the whole tree after.
    let mut mirror = before.blocks;
    for (cid, bytes) in slice.blocks.iter() {
        mirror.insert(cid.codec(), bytes.to_vec());
    }
    let export = write_repository(&slice.commit, &mirror, Vec::new()).expect("a file");
    assert!(export == second.car, "the files differ");

    let conflict = |result| matches!(result, Err(RepositoryError::Tree(TreeError::Conflict)));
    assert!(conflict(read(&changes, &second.data)));
    // Two changes at one key can state a record that the tree never had.
    let forge = |before, after| Change {
        key: b"test.purrack.note/forged"[..].into(),
        before,
        after,
    };
    let record = changes[0].after;
    let mut twice = changes.clone();
    twice.extend([forge(record, None), forge(None, record)]);
    assert!(conflict(read(&twice, &first.data)));
    for index in 0..changes.len() {
        let mut fewer = changes.clone();
        let left_out = fewer.remove(index);
        assert!(conflict(read(&fewer, &first.data)), "{left_out:?}");
        let mut wrong = changes.clone();
        wrong[index].before = Some(first.cid);
        assert!(conflict(read(&wrong, &first.data)), "{left_out:?}");
    }
}

#[test]
fn a_commit_without_changes_needs_no_node() {
    let [step, _] = steps();
    let file = car(step.cid, &blocks_of(&step.car)[..1]);
    let read = |before| Slice::read(file.as_slice(), LIMITS, before, &[]);
    let slice = read(&step.data).expect("a slice");
    assert_eq!(*slice.commit.cid(), step.cid);
    assert_eq!(slice.blocks.len(), 1);
    assert!(read(&step.cid).is_err());
}

#[test]
fn a_proof_gives_the_record_or_its_absence() {
    let [step, _] = steps();
    let repository = step.read();
    for (path, record) in step
        .writes
        .iter()
        .cloned()
        .chain([("test.purrack.note/99".to_owned(), None)])
    {
        let file = write_proof(
            &repository.commit,
            path.as_bytes(),
            &repository.blocks,
            Vec::new(),
        );
        let file = file.expect("a proof");
        let read = |file: &[u8]| Proof::read(file, LIMITS, path.as_bytes());
        let proof = read(&file).expect("a proof");
        assert_eq!(proof.commit, repository.commit);
        let expected = record.map(|record| (record.cid(), record.to_drisl()));
        assert_eq!(proof.record, expected, "{path}");

        // Without its top node, the file shows nothing.
        let mut blocks = blocks_of(&file);
        blocks.retain(|(cid, _)| *cid != step.data);
        let read = read(&car(step.cid, &blocks));
        assert!(matches!(
            read,
            Err(RepositoryError::Tree(TreeError::Missing(_)))
        ));
    }
}

#[test]
fn a_damaged_or_long_file_is_refused() {
    let [step, _] = steps();
    let read = |file: &[u8], limits| {
        let blocks = Reader::new(file, limits)?.collect::<Result<Vec<_>, _>>()?;
        Ok::<_, CarError>(blocks.len())
    };
    let count = blocks_of(&step.car).len();
    let length = step.car.len() as u64;
    let exact = |max_bytes| Limits {
        max_bytes,
        ..LIMITS
    };
    assert_eq!(read(&step.car, exact(length)).ok(), Some(count));
    for limit in 0..length {
        let result = read(&step.car, exact(limit));
        assert!(
            matches!(result, Err(CarError::TooLong)),
            "{limit}: {result:?}"
        );
    }

    // A cut between two blocks cannot show, and every other cut does.
    let mut whole = 0;
    for end in 0..step.car.len() {
        whole += usize::from(read(&step.car[..end], LIMITS).is_ok());
    }
    assert_eq!(whole, count);

    let block = |bytes: &[u8]| {
        let mut file = car(step.cid, &[]);
        file.extend_from_slice(bytes);
        read(&file, LIMITS)
    };
    let mut item = vec![37];
    item.extend(Cid::of(Codec::Raw, b"x").to_bytes());
    item.push(b'x');
    assert_eq!(block(&item).ok(), Some(1));
    item[36] ^= 1;
    assert!(matches!(block(&item), Err(CarError::Corrupt(_))));
    // An empty item, a length in a longer form and one without an end.
    for bytes in [&[0][..], &[0x80, 0], &[0xFF; 12]] {
        assert!(matches!(block(bytes), Err(CarError::Framing)), "{bytes:?}");
    }
    // A length far above the limit takes no memory.
    let huge = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F];
    assert!(matches!(block(&huge), Err(CarError::TooLong)));
    // Identifiers of other kinds are counted: version 0, and an identity hash.
    let mut others = vec![35, 0x12, 0x20];
    others.extend([7; 33]);
    others.extend([6, 1, 0x55, 0, 1, b'x', b'x']);
    let mut file = car(step.cid, &[]);
    file.extend(others);
    let mut reader = Reader::new(file.as_slice(), LIMITS).expect("a header");
    assert!(reader.next().is_none());
    assert_eq!(reader.skipped(), 2);
}

#[test]
fn a_header_of_another_kind_is_refused() {
    let header = |fields: Vec<(&str, Data)>| {
        let fields = fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value));
        let bytes = Object::new(fields.collect()).expect("an object").to_drisl();
        let mut file = vec![u8::try_from(bytes.len()).expect("a short header")];
        file.extend(bytes);
        Reader::new(file.as_slice(), LIMITS).map(|reader| reader.roots().len())
    };
    let roots = || ("roots", Data::Array(Vec::new()));
    assert_eq!(
        header(vec![roots(), ("version", Data::Integer(1))]).ok(),
        Some(0)
    );
    for fields in [
        vec![roots(), ("version", Data::Integer(2))],
        vec![roots()],
        vec![("version", Data::Integer(1))],
        vec![
            ("roots", Data::Array(vec![Data::Null])),
            ("version", Data::Integer(1)),
        ],
    ] {
        assert!(matches!(header(fields), Err(CarError::Header)));
    }
    assert!(matches!(
        Reader::new(&[][..], LIMITS),
        Err(CarError::Header)
    ));
}
