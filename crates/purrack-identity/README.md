<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-identity

Accounts of the [AT Protocol](https://atproto.com/specs/atp): what a
[DID](https://atproto.com/specs/did) document says about an account, whether
its [handle](https://atproto.com/specs/handle) is its own, and which host may
write for it. For a [`did:plc`](https://web.plc.directory/spec/v0.1/did-plc), it
replays the log of operations and shows who held the account over time.

The crate sends no request. It names what to look up, and the caller passes the
answers. [`purrack-resolve`](../purrack-resolve/README.md) does so through the
network of a host.

```rust
use purrack_atproto::Did;
use purrack_identity::{Account, AccountStatus, Answer, Confirmation, Discovery, Endpoint, Identity, Lookup, Method, Network};

let did = Did::new("did:web:cat.test")?;
let network = Network::Development;
let directory = Endpoint::parse("https://plc.test", network)?;
let url = Method::of(&did, network)?.document_url(&did, &directory);
assert_eq!(url, "https://cat.test/.well-known/did.json");

let identity = Identity::from_document(
    &did,
    r##"{"id": "did:web:cat.test", "alsoKnownAs": ["at://Tom.cat.test"],
        "verificationMethod": [{"id": "did:web:cat.test#atproto", "type": "Multikey",
            "controller": "did:web:cat.test",
            "publicKeyMultibase": "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo"}],
        "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": "https://pds.test"}]}"##,
    network,
)?;

let handle = identity.claimed_handle().ok_or("no handle")?.clone();
let lookup = Lookup::new(&handle, network).ok_or("a reserved handle")?;
assert_eq!(lookup.dns_name().as_deref(), Some("_atproto.tom.cat.test"));
assert_eq!(lookup.well_known_url(), "https://tom.cat.test/.well-known/atproto-did");
let discovery = Discovery {
    handle: handle.clone(),
    dns: Answer::from_txt(["did=did:web:cat.test"]),
    https: Answer::Unavailable,
};
assert_eq!(identity.confirm(&discovery, network), Confirmation::Confirmed(handle));

// A host that the account left loses the right to write.
let now = 1_800_000_000_000;
let hour = 60 * 60 * 1000;
let former = Endpoint::parse("https://old.test", network)?;
let key = *identity.signing_key().ok_or("no key")?;
let current = Endpoint::parse("https://pds.test", network)?;
let account = Account::new(identity, AccountStatus::ACTIVE, now);
assert!(account.check_writer(&current, &key, now + 60_000, hour).is_ok());
assert!(account.check_writer(&former, &key, now, hour).is_err());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| DID methods | `did:plc` and `did:web`. A `did:web` names a hostname without a path. An unsupported method and a wrong identifier are different errors |
| Hosts | The public network admits HTTPS and no reserved domain. The network for development adds `localhost`, `.test` and HTTP. An IP address is refused |
| Documents | The `id` must be the DID asked for. A wrong entry is ignored, and the account then lacks that part |
| Keys | P-256 and secp256k1. The signing key, the Spaces key and the keys that control a DID have types of their own. The Spaces key is on P-256 |
| Handles | DNS wins over HTTPS. A handle is confirmed only if it names the DID whose document claims it. A reserved handle has no `Lookup` |
| No answer | If neither way gives a DID and one gives no answer, the handle is unresolved, which is not the same as absent |
| Operation logs | `History::replay` checks the DID, each content identifier, each signature and the recovery rules. The caller passes the check of a signature, for which `verify_signature` serves. The crate refuses the upper of the two values of `s` in any case. An operation has at most 7500 bytes and ten rotation keys |
| New operations | A `Draft` keeps what it does not change, also unknown keys and services. A `SecretKey` of the host signs it for one `Purpose`, or the caller signs its message. `MemoryKey` is a `SecretKey` in memory for the purposes that the host names. With a key in a secure device, the host implements `SecretKey`, and no private key enters the crate. `History::append` on a clone checks the result before it goes to the directory. An account with more than five rotation keys, or a repeated one, needs a new list first |
| Own records | `txt_record`, `serve_handle` and `serve_document` give what a server says about its own accounts. A request for a name that the network does not admit, or for an account that the caller does not name, has no answer |
| Discovery requests | The host owns the sockets. `serve_discovery` answers `GET` on the two `/.well-known` paths with 200, another method there with 405 and `Allow: GET`, and everything it does not serve with 404. `serve_txt` gives the record at `_atproto.<handle>` |
| Spaces KEM key | `Purpose::SpacesKem` marks the private part of the Spaces key. A `SecretKey` refuses to sign with it, and `MemoryKey` signs nothing if it has this purpose. Key agreement and decapsulation are the host's work |
| Status | The flag `active` decides, and the reason explains it. The status is a statement of one host without a signature |
| Writing | A host may write if the document names it and its signing key, the document is recent, and the account is active. `Account::expire` ends that until a later lookup gives the document. The late answer of an earlier lookup changes nothing. `Account::refute` is for a server that says that there is no document, and it holds even if the clock went back |

A single owner creates an account, moves it and recovers it:

```rust
use purrack_atproto::Handle;
use purrack_identity::{
    Curve, Draft, Endpoint, History, MemoryKey, Network, Purpose, RotationKey, SecretKey,
    SigningKey, verify_signature,
};

// A host draws 32 bytes at random for each key. These stand in for them.
let rotates = [Purpose::PlcOperation];
let owner = MemoryKey::from_scalar(Curve::P256, &[1; 32], &rotates)?;
let server = MemoryKey::from_scalar(Curve::K256, &[2; 32], &rotates)?;
let signing = MemoryKey::from_scalar(Curve::K256, &[3; 32], &[Purpose::Commit])?;
let rotation = |key: &MemoryKey| RotationKey(key.public_key());
let (network, now, hour) = (Network::Development, 1_800_000_000_000, 60 * 60 * 1000);

let mut draft = Draft::first(&[rotation(&owner), rotation(&server)]);
draft.set_handle(&Handle::new("tom.cat.test")?);
draft.set_signing_key(&SigningKey(signing.public_key()));
draft.set_host(&Endpoint::parse("https://old.test", network)?);
let operation = draft.sign_with(&owner)?;
let mut history = History::begin(operation, now, network, &verify_signature)?;
let did = history.did().clone();

// The former server takes the account over. The key of the owner is stronger.
let first = history.current().ok_or("no operation")?.clone();
let mut theft = Draft::after(&first).ok_or("an ended DID")?;
theft.set_rotation_keys(&[rotation(&server)]);
let operation = theft.sign_with(&server)?;
history.append(operation, now + hour, network, &verify_signature)?;

let mut rescue = Draft::after(&first).ok_or("an ended DID")?;
rescue.set_rotation_keys(&[rotation(&owner)]);
rescue.set_host(&Endpoint::parse("https://new.test", network)?);
let operation = rescue.sign_with(&owner)?;
history.append(operation, now + 2 * hour, network, &verify_signature)?;

let state = history.current().and_then(|now| now.state.as_ref()).ok_or("an ended DID")?;
assert_eq!(state.identity.did(), &did);
assert_eq!(state.identity.host().map(ToString::to_string).as_deref(), Some("https://new.test"));
assert_eq!(history.operations()[1].undone_by, Some(2));
# Ok::<(), Box<dyn std::error::Error>>(())
```

`tests/fixture/account.json` holds the life of one synthetic account: its
operation log with real signatures, its DID documents, and recorded lookups of its
handles. `tools/identity_fixture.py` at the root of the repository writes it. The
keys follow from public seeds, so use them for tests alone.

Reading a compressed public key checks its form and not whether its point is on the
curve. `verify_signature` refuses a key whose point is not, and an uncompressed one is
refused when it is read. The check uses ECDSA with SHA-256 from
`thin-rust-ecdsa`, on both curves.

An operation log cannot prove that it is complete. A directory can leave out the
newest operations, or undone ones and so the trace of a takeover. The times are
also its own statement, and the recovery window rests on them.

The caller supplies the time and decides how old a document may be.
