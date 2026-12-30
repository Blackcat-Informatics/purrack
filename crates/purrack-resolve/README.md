<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-resolve

Looks up accounts of the [AT Protocol](https://atproto.com/specs/atp): which
[DID](https://atproto.com/specs/did) a [handle](https://atproto.com/specs/handle)
names, what the document of a DID says, and whether the two name each other. The
rules are those of [`purrack-identity`](../purrack-identity/README.md). This crate
sends the requests, through the HTTP exchange and the TXT lookup of the host.

```rust
use std::time::Duration;

use purrack_atproto::Handle;
use purrack_exchange::{TxtLookup, Unavailable};
use purrack_identity::{Endpoint, Network};
use purrack_resolve::Resolver;
use purrack_testkit::Replay;

/// Stands in for the name server of a host.
struct Dns;

impl TxtLookup for Dns {
    fn txt(&self, name: &str, _: Duration) -> Result<Vec<String>, Unavailable> {
        assert_eq!(name, "_atproto.tom.cat.test");
        Ok(vec!["did=did:web:cat.test".to_owned()])
    }
}

// Stands in for the HTTP client of a host.
let http = Replay::from_json(r#"{"exchanges": [
    {"request": {"method": "GET", "target": "https://tom.cat.test/.well-known/atproto-did",
        "headers": [["accept", "text/plain"]]},
     "response": {"status": 404}},
    {"request": {"method": "GET", "target": "https://cat.test/.well-known/did.json",
        "headers": [["accept", "application/did+ld+json, application/json"]]},
     "response": {"status": 200,
        "body": "{\"id\": \"did:web:cat.test\", \"alsoKnownAs\": [\"at://tom.cat.test\"]}"}}
]}"#)?;

let network = Network::Development;
let directory = Endpoint::parse("https://plc.test", network)?;
let resolver = Resolver::new(&http, Dns, network, directory);
let identity = resolver.account_of(&Handle::new("tom.cat.test")?)?;
assert_eq!(identity.did().as_str(), "did:web:cat.test");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Handles | DNS and HTTPS are both asked, one after the other. DNS wins, and `Discovery` keeps both answers |
| No answer | A failure, a time limit and a status such as 500 are no answer. The handle is then unresolved, which is not the same as absent. A host without DNS returns an error for each TXT lookup, and HTTPS decides |
| Documents | `did:plc` from the directory that the caller names, and `did:web` from its own host. The statuses 404 and 410 say that there is no document. Any other failure says nothing about the account |
| Changes | `Resolver::refresh` reads the document of an account again. If the server says that there is none, the account expires and no host may write for it. If there is no answer, the last document holds until its age ends that right |
| Names | A handle, a DID or a redirect that names a host which the `Network` does not admit gets no request. That covers reserved domains, IP addresses and, on the public network, plain HTTP and, for a redirect, any port but 443 |
| Redirects | A lookup of a handle over HTTPS follows at most `MAX_REDIRECTS` redirects. A DID document must come from its own address, so a redirect is an error. The type of an answer is not checked, and its content decides |

The host has these duties, since only it sees the network:

- Refuse a public name that has a private address.
- Limit the size of each answer. The crate gets the whole body, and refuses a
  document that is longer than `MAX_DOCUMENT_BYTES` of `purrack-identity`.
- Return each redirect as the response that it is. If the host follows redirects
  itself, only the last address is checked, and only after the request.

The crate caches nothing. The caller decides how long an answer holds and when to
ask again.
