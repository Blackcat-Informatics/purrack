<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-solid

A client that reads [Solid](https://solidproject.org/TR/2024/protocol-20240512)
pods: the profile of a WebID, its storage, containers, type indexes and any other
resource. It opens no connection. Each request goes through the HTTP exchange of
[`purrdf-sparql-eval`](https://docs.rs/purrdf-sparql-eval), which the host supplies.

```rust
use purrack_solid::Client;
use purrdf_sparql_eval::{HttpExchangeRequest, HttpFailure, HttpOutcome, HttpResponse, HttpStatus};

// This stands in for the HTTP client of a host.
let host = |request: HttpExchangeRequest<'_>| -> Result<HttpOutcome, HttpFailure> {
    let response = match request.target {
        "https://pod.test/card" => HttpResponse::new(HttpStatus::OK, br#"
            <#me> <http://www.w3.org/ns/pim/space#storage> </cat/> ."#.to_vec()),
        "https://pod.test/cat/" => HttpResponse::new(HttpStatus::OK, br#"
            <> <http://www.w3.org/ns/ldp#contains> <notes/>, <photo> ."#.to_vec()),
        other => return Err(HttpFailure::Denied(other.to_owned())),
    };
    Ok(HttpOutcome::Response(response.with_header("content-type", "text/turtle")))
};

let client = Client::new(host);
let profile = client.profile("https://pod.test/card#me")?;
let listing = client.container(&profile.storages[0])?;
let names: Vec<_> = listing.members.iter().map(|member| member.url.as_str()).collect();
assert_eq!(names, ["https://pod.test/cat/notes/", "https://pod.test/cat/photo"]);
# Ok::<(), purrack_solid::ReadError>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Requests | `GET`, and `POST` for a subscription, for a delivery to an inbox and for a token. The first two are the only writes. `Client::tokens` POSTs a token request. The client adds no credentials by itself, and it refuses a URL with userinfo, which RFC 9110 does not allow in a request. A profile, a listing and a type index ask for Turtle or JSON-LD. The host enforces the time limit and bounds the size of a body |
| Redirects | The client follows none. A host that follows one reports the URL that answered, and relative references resolve against that URL. A redirect that the host returns is a `ReadError::Status`, which keeps the response with its header fields. A redirect that the host hides as opaque gives `ReadError::NoResponse`, since its status and location are unknown |
| Media types | `Client::get` gives the bytes of any resource. Where RDF is needed, another media type is an error that names it. A JSON-LD document must carry its context inline, since no remote context is loaded. Relative references resolve against the URL that answered, with its query, as RFC 3986 requires. A listing names its container with or without the query |
| Storage | `Resource::is_storage` reads the `Link` field of one response. A link with an anchor counts only if the anchor is the URL that answered. `Client::storage_of` walks up the path, with at most `MAX_WALK_REQUESTS` requests, and then gives `ReadError::WalkLimit`. The walk starts at the URL that answered, which can be on another origin after a redirect. `Profile::storages` holds what a profile claims |
| Unknown storage | The walk goes on past a refusal or a malformed `Link` line, since storages do not overlap. If it finds none, the first of these is an error and not the answer that there is no storage |
| Profiles | Only statements of the default graph with the WebID as their subject count. `Client::profile_in` reads one more document that the caller names, and no document is followed by itself |
| Containers | A member lies directly below the container. Other resources that a listing names as contained stand apart in `Container::misplaced` |
| Auxiliary resources | `Resource::related` finds them by their link relation. No URL is derived from the name of a resource |
| Notifications | `Client::notification_descriptions` reads the descriptions that a resource names through its `describedby` links and its storage's description link, each as JSON-LD, with [`purrack-notify`](../purrack-notify). A description in expanded JSON-LD, as Community Solid Server 7.3.1 gives it, is read as RDF. A document whose root does not use a context of the protocol is passed over if it names a remote context at any depth. A target of another media type, or a document that names no service and no channel, is passed over too. If no description is found and a line of `Link` is malformed, the result is `ReadError::LinkField`. `Client::subscribe` POSTs a subscription request to a service and reads the channel from the response. A refusal is a `ReadError::Status`, whose code is the status of the service, such as 415 or 422. `Client::post_to_inbox` POSTs a body to an inbox and needs a success. The channel then connects through the host with `Channel::connect` of that crate |
| Login | `Client::provider`, `Client::tokens` and `Client::identify` carry the steps of [`purrack-oidc`](../purrack-oidc). `identify` confirms the issuer in the profile of the WebID. A server that needs its nonce in the proof gets the request once more |
| Session | `Session` is an exchange that adds an access token and a new proof to each request, so each operation of a `Client` over it is authenticated. Only an origin of HTTPS that the caller names with `Session::allow` gets the token. A host that follows redirects by itself must drop the fields `Authorization` and `DPoP` when the origin changes |
| Access control | `Client::access_control` reads the document that the `acl` link of a resource names, and reads it as Turtle. The language is the one that the document states with a `Link` of `rel="type"`: [ACP](https://solidproject.org/TR/acp) when the type is `acp:AccessControlResource`, otherwise [WAC](https://solidproject.org/TR/wac). It gives `None` for a 404 on the resource or on its document, and for a resource with no `acl` link, since an inheriting resource has no document of its own. It gives an error for two `acl` links, a malformed `Link` line that names no document or that would hide the type of a document, a document that is not Turtle, or one that does not parse. An error text omits the parser's diagnostic, which can quote the document. `Client::wac_effective` walks up from a resource to the WAC document that controls it, up to and including the root container that the caller names, through `purrack_acl::wac::Effective::discover`. A document in Access Control Policy stops that walk with `ReadError::NotWac`, and a request is evaluated with `Effective::evaluate` without network access |
| `WAC-Allow` | An unknown permission group or access mode is passed over, and a malformed line is ignored, as section 6.1 of [Web Access Control](https://solidproject.org/TR/2024/wac-20240512) requires |
| Type indexes | A registration has the type `solid:TypeRegistration` and gives resources or containers for its classes, by [Type Indexes](https://solid.github.io/type-indexes/) 1.0.0 |
| URLs | A URL is absolute, with the scheme `http` or `https`. The client sends a request in one spelling: lower-case scheme and host, no default port, dot segments removed, a root path for an origin, and no fragment. It compares a WebID and the URLs of a listing in the same spelling, with their fragments kept. Only ASCII characters are accepted |

The caller shows the login page in a browser. A proof is signed with `ES256` by a
[`ProofKey`](purrack_oidc::ProofKey): `purrack-oidc` gives [`P256ProofKey`](purrack_oidc::P256ProofKey)
for a key that the host holds in memory, and a caller with its key elsewhere implements the trait.
