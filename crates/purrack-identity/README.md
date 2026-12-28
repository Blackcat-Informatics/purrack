<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-identity

Accounts of the [AT Protocol](https://atproto.com/specs/atp): what a
[DID](https://atproto.com/specs/did) document says about an account, whether
its [handle](https://atproto.com/specs/handle) is its own, and which host may
write for it. For a [`did:plc`](https://web.plc.directory/spec/v0.1/did-plc), it
replays the log of operations and shows who held the account over time.

The crate sends no request. It names what to look up, and the caller passes the
answers.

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
| Operation logs | `History::replay` checks the DID, each content identifier, each signature and the recovery rules. The caller passes the check of a signature. An operation has at most 7500 bytes and ten rotation keys |
| Status | The flag `active` decides, and the reason explains it. The status is a statement of one host without a signature |
| Writing | A host may write if the document names it and its signing key, the document is recent, and the account is active. `Account::expire` ends that until the document is read again |

The crate checks the form of a public key and not whether its point is on the
curve. It has no ECDSA of its own.

An operation log cannot prove that it is complete. A directory can leave out the
newest operations, or undone ones and so the trace of a takeover. The times are
also its own statement, and the recovery window rests on them.

The caller supplies the time and decides how old a document may be.
