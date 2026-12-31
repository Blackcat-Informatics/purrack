<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-repo

[Repositories](https://atproto.com/specs/repository) of the AT Protocol: the tree
that maps paths to records, the signed commit on top of it, and the
[CAR files](https://ipld.io/specs/transport/car/carv1/) that carry both between
servers. The module `store` keeps the blocks in a GTS file. The caller publishes the
file, signs, and checks signatures.

```rust
use purrack_atproto::{Codec, Did, Limits, Object};
use purrack_identity::{Identity, Network, PublicKey};
use purrack_repo::{BlockMap, Draft, Proof, Tree, car, write_proof};

let did = Did::new("did:web:cat.test")?;
let account = Identity::from_document(
    &did,
    r##"{"id": "did:web:cat.test",
        "verificationMethod": [{"id": "did:web:cat.test#atproto", "type": "Multikey",
            "controller": "did:web:cat.test",
            "publicKeyMultibase": "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo"}]}"##,
    Network::Development,
)?;
// These stand in for the key store of a host and its check of a signature.
let sign = |_: &[u8]| [1; 64];
let verify = |_: &PublicKey, message: &[u8], signature: &[u8; 64]| sign(message) == *signature;

let mut blocks = BlockMap::default();
let mut tree = Tree::default();
let record = Object::from_json(r#"{"$type": "test.cat.note", "text": "Meow."}"#, Limits::DEFAULT)?;
let record = blocks.insert(Codec::Drisl, record.to_drisl());
tree.insert(b"test.cat.note/1", record, &blocks)?;
let data = tree.save(&mut blocks)?;
let draft = Draft { did, data, rev: "3mbd6ifbt2222".parse()?, prev: None };
let signature = sign(&draft.message()?);
let commit = draft.sign(signature)?;

// Another server learns that the account has no second note.
let file = write_proof(&commit, b"test.cat.note/2", &blocks, Vec::new())?;
let limits = car::Limits { max_block_bytes: 1 << 20, max_bytes: 1 << 24 };
let proof = Proof::read(file.as_slice(), limits, b"test.cat.note/2")?;
proof.commit.verify(&account, &verify)?;
assert_eq!(proof.record, None);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Trees | The same records give the same tree after any history. Nodes are read when they are needed and checked against their identifiers, the order of keys and the layer of each key |
| Limits of a tree | A node has at most 256 entries, and a key has at most 1024 bytes |
| Missing blocks | A question that needs an absent block fails, and never reads as an absent key |
| Commits | Version 3, where the field `prev` must be there and can be null. The revision, the top of the tree and the identifier of the commit are separate values |
| Signatures | `Draft::sign_with` asks a key that the host holds for commits. `Commit::verify` binds the commit to the DID of the account and its present signing key. The caller passes the ECDSA check, and `purrack-identity` refuses the upper of the two values of `s` |
| CAR files | Version 1 with limits for a block and for the file. Each block is checked against its identifier. Blocks come in any order and can repeat |
| Whole repositories | `Repository::read` needs every node and record, and leaves out each block that the commit does not reach. `write_repository` puts each parent before its parts |
| Record views | `Repository::records` gives each record its AT URI and path, its content version, the signed commit and tree root that reach it, its value as stored, and its CID links. It interprets nothing in a value. Observations of a host are not in the repository and are not given |
| Projections | `Repository::project` gives every record as RDF, in the IRIs of the caller's `Vocabulary`. It keeps unknown fields, nulls, the order of an array and its repeats, bytes and links, and gives no field a meaning. A record is a node of its own, apart from its content version. The dataset is derived data: the blocks stay the authority, and it proves neither the signature nor that it is complete. `Repository::project_selected` gives the records that the caller accepts for an audience. It adds no name of another record, but an accepted record can name one by a link or in its text. It does not declare that any record is left out. Its tree root shows that a record is missing and lets a reader confirm a guess of its content. `Repository::project_visible` leaves out each record that `hidden_by_labels` hides at the time of observation, and gives no projection when the labels give no decision |
| Slices | `write_slice` holds the new blocks of a commit and what the check of its changes needs. `Slice::read` undoes the stated changes, at most one for each key, and compares the result with the tree before. The slice of a commit without changes can lack the top node |
| Following | A `Follower` starts from a whole repository and applies the slice of each later commit, with a decision of the caller about its signature. It refuses a slice that does not follow its tree, leaves out a change or a record, or has no later revision, and then keeps the last commit that it applied in full. Its records and datasets are those of a repository read at that commit. Every record stays in memory |
| Coverage | `Repository::coverage` gives each record of a snapshot, and each path that the caller expects, one outcome: projected, stale, withheld, withdrawn, unfamiliar or omitted. `Follower::agrees_with` compares the commit and every record of a follower with a read of a snapshot, and reports an unreadable snapshot as an error |
| Proofs | `write_proof` and `Proof::read` show the record under one key, or that there is none |
| Storage | Each block is one blob of a [GTS](https://docs.rs/purrdf-gts) file with its exact bytes. An `Index` maps the identifiers of one account to the pins of GTS, and both names are checked against the bytes |
| Reopening | `Index::rebuild` needs the blobs of the file alone. It takes the newest commit that a checkpoint wrote for each account, asks the caller for its signature, and needs every block of its tree. A record with the form of a commit is no head, and the fault of one account leaves the others readable |
| New blocks | A `Store` holds them in memory up to a limit. `Store::checkpoint` writes those that the commit reaches to a segment, and refuses a commit that reaches a block which the account lacks. `Store::published` drops them when the file is durable |

Reading does not check the signature, because the reader then has no identity to
check it with. Call `Commit::verify` before you use the result. Compare the
revision with that of the last commit as well, because an old commit keeps a valid
signature.

A reader of a CAR file holds the blocks in memory. `Repository::read` and
`Slice::read` hold a second copy of those that they return, so they can need twice
the limit of the file. A
file that was cut between two blocks has no mark of it, and the missing part shows
when the tree is read. The files carry no media: a record refers to its blobs by
their identifiers.

The signatures of a GTS file and those of commits are separate. The caller reads the
GTS file with its own trust and limits, and `Index::rebuild` asks for the signature
of each commit. A GTS file with frames after its last commit is refused, so read its
committed part alone. A deleted record stays in the file and has no pin after a
rebuild.

`tests/fixture/repository.json` holds two commits of one synthetic account, from
before and after its move to another host. `tools/repository_fixture.py` at the root
of the repository writes it with an encoder and a tree builder of its own.

`tests/fixture/reference.json` holds five commits of another synthetic account,
written by version 0.13.0 of the reference implementation, `@atproto/repo`. The
script `tools/reference_repository.mjs` made it. That library takes revisions from
the clock, so a new run gives other commits.

`tools/read_repository.mjs` reads the exports of this crate with the same library. The
example `reader_inputs` commits the writes of that record, reopens each commit from a
GTS file with empty indexes, and writes the exports. The script compares every record
of each whole repository and every write of each slice with the record, and checks each
proof and its opposite claim. It also needs the library to refuse another account,
another key, a changed byte and a changed signature, each for its own reason. It checks
no incomplete file: the tests of this crate do that. No gate runs it.
