<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-atoauth

The pure checks and metadata documents of the
[AT Protocol OAuth profile](https://atproto.com/specs/oauth), for an authorization
server and a resource server.

The crate opens no socket and keeps no state. The host fetches each document and
passes its bytes.

```rust
use purrack_atoauth::{Origin, Scopes, protected_resource_document};
use purrack_identity::Network;

let server = Origin::parse("https://pds.cat.test", Network::Development)?;
let scopes = Scopes::new(["atproto"])?;
let document = protected_resource_document(&server, &server, &scopes);
assert!(document.contains(r#""authorization_servers":["https://pds.cat.test"]"#));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Origins | An issuer and a resource server are HTTPS origins in one spelling, compared byte for byte |
| Resource metadata | `protected_resource_document` names the resource, one authorization server and the scopes |
| Server metadata | `authorization_server_document` states the code and refresh grants, the response type `code`, PKCE `S256`, `ES256` for `DPoP` and client assertions, pushed requests only and metadata documents as client identifiers. A host that serves it takes on these duties |
| Issuer | `check_issuer` compares the `issuer` of fetched metadata with the one asked for |
| Account binding | `check_issuer_binding` takes the DID document of an account and the resource metadata of the server that it names. That metadata is about this server and names the issuer as its only authorization server |
| Freshness | The caller reads the DID document and the metadata anew for a login, and matches the DID with the subject of the session |
| PKCE | `S256` only. A verifier has 43 to 128 characters of the unreserved set of RFC 7636 |
| Client identifier | An HTTPS address without a port, user information or a fragment, with a host that the network admits. IP addresses are refused |
| Retrieval | The host reads a `ClientId` before it fetches. It refuses private addresses after name resolution, follows no redirect and bounds the answer in size and time |
| Client metadata | At most 64 KiB, one JSON object with unique names. Its `client_id` is the address that it was fetched from |
| Client authentication | `none`, or `private_key_jwt` with `ES256` and exactly one of `jwks` and `jwks_uri`. The method is required |
| Redirect URIs | HTTPS without a fragment. A native client's redirect has the origin of its identifier. No loopback address and no private-use scheme is admitted |
| Redirect match | Byte for byte against the list of the metadata |

## Not in this crate

- Sockets, name resolution and fetching
- Login, consent screens, storage and key custody
- Pushed authorization requests and their storage
- Codes, access tokens and token issuance
- Refresh-token rotation and revocation
- `DPoP` proof verification, `DPoP` nonce state and replay storage
- The verification of client assertions and of the keys of a client
- The development client `http://localhost`, loopback redirects and private-use
  redirect schemes
