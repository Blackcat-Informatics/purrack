<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-identity

Accounts of the [AT Protocol](https://atproto.com/specs/atp): what a
[DID](https://atproto.com/specs/did) document says about an account, whether
its [handle](https://atproto.com/specs/handle) is its own, and which host may
write for it. For a [`did:plc`](https://web.plc.directory/spec/v0.1/did-plc), it
replays the log of operations and shows who held the account at any time.

The crate sends no request. It names what to look up, and the caller passes the
answers.

```rust
use purrack_atproto::Did;
use purrack_identity::{Answer, Confirmation, Discovery, Endpoint, Identity, Method, Network};
use purrack_identity::{dns_name, well_known_url};

let did = Did::new("did:web:cat.test")?;
let network = Network::Development;
let directory = Endpoint::parse("https://plc.test", network)?;
let url = Method::of(&did, network)?.document_url(&did, &directory);
assert_eq!(url, "https://cat.test/.well-known/did.json");

let account = Identity::from_document(
    &did,
    r##"{"id": "did:web:cat.test", "alsoKnownAs": ["at://Tom.cat.test"],
        "verificationMethod": [{"id": "did:web:cat.test#atproto", "type": "Multikey",
            "controller": "did:web:cat.test",
            "publicKeyMultibase": "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo"}],
        "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": "https://pds.test"}]}"##,
    network,
)?;

let handle = account.claimed_handle().ok_or("no handle")?.clone();
assert_eq!(dns_name(&handle).as_deref(), Some("_atproto.tom.cat.test"));
assert_eq!(well_known_url(&handle), "https://tom.cat.test/.well-known/atproto-did");
let discovery = Discovery {
    handle: handle.clone(),
    dns: Answer::from_txt(["did=did:web:cat.test"]),
    https: Answer::Unavailable,
};
assert_eq!(account.confirm(&discovery, network), Confirmation::Confirmed(handle));

// A host that the account left loses the right to write.
let former = Endpoint::parse("https://old.test", network)?;
let key = *account.signing_key().ok_or("no key")?;
assert!(account.check_writer(&former, &key).is_err());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| DID methods | `did:plc` and `did:web`. A `did:web` names a hostname without a path. An unsupported method and a wrong identifier are different errors |
| Hosts | The public network admits HTTPS and no reserved domain. The network for development adds `localhost`, `.test` and HTTP. An IP address is refused |
| Documents | The `id` must be the DID asked for. A wrong entry is ignored, and the account then lacks that part |
| Keys | P-256 and secp256k1. The signing key, the Spaces key and the keys that control a DID have types of their own. The Spaces key is on P-256 |
| Handles | DNS wins over HTTPS. A handle is confirmed only if it names the DID whose document claims it |
| No answer | A lookup without an answer leaves a handle unresolved, which is not the same as absent |
| Operation logs | `History::replay` checks the DID, each content identifier, each signature and the recovery rules. The caller passes the check of a signature |
| Writing | A host may write if the document names it and its signing key |

The crate checks the form of a public key and not whether its point is on the
curve. It has no ECDSA of its own. It cannot tell that a directory withholds the
newest operations. It does not know the age of a document or the status of an
account, so the caller must decide on both before a write.
