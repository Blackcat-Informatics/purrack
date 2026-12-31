<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-solid

A client that reads and writes [Solid](https://solidproject.org/TR/2024/protocol-20240512)
pods. It reads the profile of a WebID, its storage, containers, type indexes and any other
resource, and it sends the writes that [`purrack-write`](../purrack-write) builds. It reads and
writes access control documents through [`purrack-acl`](../purrack-acl). It opens no connection. Each request goes through the trait `Fetch` of
[`purrack-exchange`](../purrack-exchange), which the host implements, with a time
limit and a body limit. The host also supplies the clock for the deadline of a call
that sends several requests.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use purrack_exchange::{Clock, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime};
use purrack_solid::Client;

/// This stands in for the HTTP client of a host.
struct Host;

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        let micros = SystemTime::now().duration_since(UNIX_EPOCH).ok();
        let micros = micros.and_then(|since| u64::try_from(since.as_micros()).ok());
        micros.map(UnixTime::from_micros).ok_or(Unavailable { what: "clock" })
    }
}

impl Fetch for Host {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        let body = match request.url {
            "https://pod.test/card" => "<#me> <http://www.w3.org/ns/pim/space#storage> </cat/> .",
            "https://pod.test/cat/" => "<> <http://www.w3.org/ns/ldp#contains> <notes/>, <photo> .",
            _ => return Err(FetchError::Unavailable(Unavailable { what: "route to the server" })),
        };
        let response = Fetched {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/turtle".to_owned())],
            final_url: None,
            body: body.into(),
        };
        if response.body.len() > request.max_body {
            let response = Box::new(Fetched { body: Vec::new(), ..response });
            return Err(FetchError::TooLarge { limit: request.max_body, response });
        }
        Ok(response)
    }
}

let client = Client::new(Host, SystemClock);
let profile = client.profile("https://pod.test/card#me")?;
let listing = client.container(&profile.storages[0])?;
let names: Vec<_> = listing.members.iter().map(|member| member.url.as_str()).collect();
assert_eq!(names, ["https://pod.test/cat/notes/", "https://pod.test/cat/photo"]);
# Ok::<(), purrack_solid::ReadError>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Requests | `GET` for each read, the method of the request for `Client::write`, `PUT` for `Client::write_access`, and `POST` for a subscription, for a delivery to an inbox and for a token. The client adds no credentials by itself, and it refuses a URL with userinfo, which RFC 9110 does not allow in a request. A profile, a listing and a type index ask for Turtle or JSON-LD. |
| Body length | Each request carries a body limit, and the host stops reading there. The metadata of a login provider, a token, the response to a subscription and the answer of an inbox have at most `MAX_SMALL_BODY`, 64 KiB. A profile, a listing, a type index, an access control document and a notification description have at most `MAX_DOCUMENT_BODY`, 4 MiB. `Client::get` has 16 MiB, `DEFAULT_MAX_BODY`, unless `Client::with_max_body` sets another limit. |
| Writes | `Client::write` sends one request of `purrack-write`, which checked its patch, graph and condition before the request existed. Each answer is an `Outcome`, also a refusal and a redirect. The body of an answer over `MAX_SMALL_BODY` is not read. A `ReadError::Exchange` leaves the write in doubt, since the server can have made it. So does a `ReadError::Redirected`, which says that the host followed a redirect against the rules of `Fetch`. Read the resource before sending it again. The client has no serializer for a graph of the caller, who encodes it |
| Header fields only | `Client::storage_of`, and the request for the resource itself in `Client::access_control`, `Client::access_target`, `Client::wac_effective` and `Client::notification_descriptions`, need only the status and the `Link` field. They use `MAX_SMALL_BODY`, and a success over it is taken with its header fields. Its body was not read, so a resource of any length has a storage and rules |
| Long answers | Where the body is needed, a success over its limit is a `ReadError::Exchange` with `FetchError::TooLarge`. Its response has the status and no header field. An answer that is not a success is read by its status and header fields, whatever its length, and its body is empty if it is over the limit. If the answer to a subscription or a delivery is too long, the server can have done what was asked |
| Time | Each request has the time limit of the client, 30 seconds by default, and the host enforces it. `Client::with_timeout` sets it. A call of `Client::storage_of`, `Client::access_control`, `Client::access_target`, `Client::wac_effective`, `Client::notification_descriptions` or `Client::tokens` can send several requests and has one deadline for all of them, 60 seconds by default, which `Client::with_deadline` sets. A request gets no more time than the call has left, and after the deadline no request is sent and the call fails with `FetchError::Timeout`. An answer that arrives after the deadline is still used. The deadline follows the clock of the host, so a clock that runs back moves it. If the host tells no time, such a call is a `ReadError::Clock`. The other calls send one request and do not read the clock |
| Redirects | The client follows none, and `Fetch` requires that the host follows none. A redirect of a read is a `ReadError::Status`, which keeps the response with its header fields, so the caller decides about its `Location`. `Client::tokens` reads a redirect as a refusal of the provider instead, so it is a `FlowError`: `FlowError::Answer` unless the body holds an error code. If the host reports another URL as the one that answered, relative references resolve against that URL, a login refuses the answer, and a write is a `ReadError::Redirected` |
| Media types | `Client::get` gives the bytes of any resource. Where RDF is needed, another media type is an error that names it. A JSON-LD document must carry its context inline, since no remote context is loaded. Relative references resolve against the URL that answered, with its query, as RFC 3986 requires. A listing names its container with or without the query |
| Storage | `Resource::is_storage` reads the `Link` field of one response. A link with an anchor counts only if the anchor is the URL that answered. `Client::storage_of` walks up the path, with at most `MAX_WALK_REQUESTS` requests, and then gives `ReadError::WalkLimit`. The walk starts at the URL that answered. `Profile::storages` holds what a profile claims |
| Unknown storage | The walk goes on past a refusal or a malformed `Link` line, since storages do not overlap. If it finds none, the first of these is an error and not the answer that there is no storage |
| Profiles | Only statements of the default graph with the WebID as their subject count. `Client::profile_in` reads one more document that the caller names, and no document is followed by itself |
| Containers | A member lies directly below the container. Other resources that a listing names as contained stand apart in `Container::misplaced` |
| Auxiliary resources | `Resource::related` finds them by their link relation. No URL is derived from the name of a resource |
| Notifications | `Client::notification_descriptions` reads the descriptions that a resource names through its `describedby` links and its storage's description link, each as JSON-LD, with [`purrack-notify`](../purrack-notify). A description in expanded JSON-LD, as Community Solid Server 7.3.1 gives it, is read as RDF. A document whose root does not use a context of the protocol is passed over if it names a remote context at any depth. A target of another media type, or a document that names no service and no channel, is passed over too. If no description is found and a line of `Link` is malformed, the result is `ReadError::LinkField`. `Client::subscribe` POSTs a subscription request to a service and reads the channel from the response. A refusal is a `ReadError::Status`, whose code is the status of the service, such as 415 or 422. `Client::post_to_inbox` POSTs a body to an inbox and needs a success. The channel then connects through the host with `Channel::connect` of that crate |
| Login | `Client::provider`, `Client::tokens` and `Client::identify` carry the steps of [`purrack-oidc`](../purrack-oidc). `identify` confirms the issuer in the profile of the WebID. A server that needs its nonce in the proof gets the request once more |
| Session | `Session` is a `Fetch` that adds an access token and a new proof to each request, so each operation of a `Client` over it is authenticated. Only an origin of HTTPS that the caller names with `Session::allow` gets the token. The host follows no redirect, so the token does not reach another origin that way. A request that a server refuses for its nonce is sent once more, and both attempts share the time limit of the request by the clock of the host |
| Access control | `Client::access_control` reads the document that the `acl` link of a resource names, and reads it as Turtle. The language is the one that the document states with a `Link` of `rel="type"`: [ACP](https://solidproject.org/TR/acp) when the type is `acp:AccessControlResource`, otherwise [WAC](https://solidproject.org/TR/wac). It gives `None` for a 404 on the resource or on its document, and for a resource with no `acl` link, since an inheriting resource has no document of its own. It gives an error for two `acl` links, a malformed `Link` line that names no document or that would hide the type of a document, a document that is not Turtle, or one that does not parse. An error text omits the parser's diagnostic, which can quote the document. `Client::wac_effective` walks up from a resource to the WAC document that controls it, up to and including the root container that the caller names, through `purrack_acl::wac::Effective::discover`. A document in Access Control Policy stops that walk with `ReadError::NotWac`, and a request is evaluated with `Effective::evaluate` without network access |
| Access control writes | `Client::access_target` gives the URL of the document that the `acl` link of a resource names, also if there is no document yet, and the version that was read. It leaves out the query of the URL, on the assumption that the document of a path controls every query on it. `Client::write_access` writes the whole document there as Turtle, with one request. The condition of the request asks the server to replace only that version, or to create the document only if there is still none. If the condition fails, the outcome is `Outcome::PreconditionFailed`. A document without a strong `ETag` is not replaced. A resource with a WAC document of its own inherits nothing, so the first document must hold every rule that the resource needs. A WAC document for the root of a storage must give an agent `acl:Control`. The client takes a resource as a root if its server says so with a `Link` to `pim:Storage`, or if its path is `/`. If a malformed `Link` line can hide that, no WAC document is written. The check does not see that another resource names the document of a root as its own. A document in the other language than the one on the server is refused. If there is no document yet, the caller must know the language of the server, and an ACP document has no check for a root. Each `AccessWriteError` but `AccessWriteError::Send` means that nothing was sent |
| `WAC-Allow` | An unknown permission group or access mode is passed over, and a malformed line is ignored, as section 6.1 of [Web Access Control](https://solidproject.org/TR/2024/wac-20240512) requires |
| Type indexes | A registration has the type `solid:TypeRegistration` and gives resources or containers for its classes, by [Type Indexes](https://solid.github.io/type-indexes/) 1.0.0 |
| URLs | A URL is absolute, with the scheme `http` or `https`. The client sends a request in one spelling: lower-case scheme and host, no default port, dot segments removed, a root path for an origin, and no fragment. It compares a WebID and the URLs of a listing in the same spelling, with their fragments kept. Only ASCII characters are accepted |

The caller shows the login page in a browser. A proof is signed with `ES256` by a
[`ProofKey`](purrack_oidc::ProofKey): `purrack-oidc` gives [`P256ProofKey`](purrack_oidc::P256ProofKey)
for a key that the host holds in memory, and a caller with its key elsewhere implements the trait.
