<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-repo

[Repositories](https://atproto.com/specs/repository) of the AT Protocol: the tree
that maps paths to records, the signed commit on top of it, and the
[CAR files](https://ipld.io/specs/transport/car/carv1/) that carry both between
servers. The caller stores the blocks, signs, and checks signatures.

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
| Signatures | `Commit::verify` binds the commit to the DID of the account and its present signing key. The caller passes the ECDSA check, and `purrack-identity` refuses the upper of the two values of `s` |
| CAR files | Version 1 with limits for a block and for the file. Each block is checked against its identifier. Blocks come in any order and can repeat |
| Whole repositories | `Repository::read` needs every node and record, and leaves out each block that the commit does not reach. `write_repository` puts each parent before its parts |
| Slices | `write_slice` holds the new blocks of a commit and what the check of its changes needs. `Slice::read` undoes the stated changes and compares the result with the tree before |
| Proofs | `write_proof` and `Proof::read` show the record under one key, or that there is none |

Reading does not check the signature, because the reader then has no identity to
check it with. Call `Commit::verify` before you use the result. Compare the
revision with that of the last commit as well, because an old commit keeps a valid
signature.

A reader of a CAR file holds the blocks in memory, up to the limit of the file. A
file that was cut between two blocks has no mark of it, and the missing part shows
when the tree is read. The files carry no media: a record refers to its blobs by
their identifiers.

`tests/fixture/repository.json` holds two commits of one synthetic account, from
before and after its move to another host. `tools/repository_fixture.py` at the root
of the repository writes it with an encoder and a tree builder of its own.
