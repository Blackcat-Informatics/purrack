<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-resolve

Looks up accounts of the [AT Protocol](https://atproto.com/specs/atp): which
[DID](https://atproto.com/specs/did) a [handle](https://atproto.com/specs/handle)
names, what the document of a DID says, and whether the two name each other. The
rules are those of [`purrack-identity`](../purrack-identity/README.md). This crate
sends the requests, through the HTTP client, the TXT lookup and the clock of the host.

It also reads the operation log of a `did:plc`, sends new operations to the directory,
applies the events of the network to an account, and gives the answers of a server to the
XRPC methods of `com.atproto.identity`. It contains no server and no connection for events.

```rust
use std::time::Duration;

use purrack_atproto::Handle;
use purrack_exchange::{Clock, TxtLookup, Unavailable, UnixTime};
use purrack_identity::{Endpoint, Network};
use purrack_resolve::Resolver;
use purrack_testkit::Replay;

/// Stands in for the clock of a host, which reads the same time at each call.
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(1_000_000))
    }
}

/// Stands in for the name server of a host.
struct Dns;

impl TxtLookup for Dns {
    fn txt(&self, name: &str, _: Duration) -> Result<Vec<String>, Unavailable> {
        assert_eq!(name, "_atproto.tom.cat.test");
        Ok(vec!["did=did:web:cat.test".to_owned()])
    }
}

// Stands in for the HTTP client of a host, which answers from the recorded exchanges.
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
let resolver = Resolver::new(&http, Dns, Still, network, directory);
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
| Changes | `Resolver::refresh` reads the document of an account again. If the server says that there is none, the account expires and no host may write for it. The same holds if the clock went back and the document differs from the last one. If there is no answer, the last document holds until its age ends that right |
| Operation logs | `Resolver::history` reads and verifies the log. `Resolver::publish` sends an operation that is already appended to a history. It names the operation that this one replaces, so a stale history undoes nothing at the directory. An answer such as 502 leaves open whether the directory took it |
| Events | An `#identity` event makes the crate look up the document and the handle again. Nothing in the event itself is believed. Without an answer the account is stale |
| Names | A handle, a DID or a redirect that names a host which the `Network` does not admit gets no request. That covers reserved domains, IP addresses and, on the public network, plain HTTP and, for a redirect, any port but 443 |
| Redirects | A lookup of a handle over HTTPS follows at most `MAX_REDIRECTS` redirects. A DID document must come from its own address, so a redirect is an error. The type of an answer is not checked, and its content decides |
| Body length | The host stops reading a response at the limit that the engine gives for each kind of answer, and refuses it as too large. A DID document is at most `MAX_DOCUMENT_BYTES`, a `did:plc` log at most `MAX_LOG_BYTES` and the answer to a lookup of a handle or to a new operation at most 4 KiB |
| Time | Each request has the time limit of the resolver, 30 seconds by default, and the host enforces it. Each call of a method has one deadline in all, 60 seconds by default, which covers its requests and its redirects. A request gets no more time than the call has left, and after the deadline no request is sent. An answer that arrives after the deadline is still used. `with_timeout` and `with_deadline` set the two limits. The deadline follows the clock of the host, so a clock that runs back moves it |
| Publishing | `PublishError::Refused` means nothing changed. `PublishError::NotSent` means no request was given to the host, so nothing changed. `PublishError::Unknown` means the request was given to the host and the directory may have taken it |
| Long answers | An answer that is not a success is read by its status, whatever its length. A success over its limit is refused as too large |

## XRPC methods

| Method | Answer |
| --- | --- |
| `resolveHandle`, `resolveDid` | `Resolver::resolve_handle`, `Resolver::resolve_did` |
| `resolveIdentity`, `refreshIdentity` | `Resolver::resolve_identity`, since the crate caches nothing |
| `getRecommendedDidCredentials` | `LocalAccount::recommended_credentials` |
| `signPlcOperation` | `Resolver::sign_plc_operation`. The caller checks the token first, since the operation can give the account to another server |
| `submitPlcOperation` | `Resolver::submit_plc_operation`. It refuses an operation that changes the server, a key of the server or the handle |
| `updateHandle` | `Resolver::update_handle`. The handle must already name the account |
| `requestPlcOperationSignature` | None. It sends a code by email, and the crate has no mail |

The caller authenticates the account for each method that takes a `LocalAccount`. An
`XrpcError` holds the status and the body of the answer.

## Duties of the host

The host has these duties, since only it sees the network:

- Refuse a public name that has a private address.
- Keep the body limit and the time limit of each request, as `Fetch` of
  [`purrack-exchange`](../purrack-exchange/README.md) states them, and the time limit
  of each TXT lookup.
- Return each redirect as the response that it is, as `Fetch` requires. If a host
  follows one itself, only the last address is checked, and only after the request.

The crate caches nothing. The caller decides how long an answer holds and when to
ask again.
