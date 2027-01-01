<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Changelog

## Unreleased

- Add `purrack-archive`: `export` reads a container of a Solid pod into a GTS container
  archive, and a later export adds what changed and a tombstone for what is gone.
  `restore` creates the latest state in a pod, with the access control documents last,
  and reports an outcome for each resource. It writes nothing outside the target, and it
  changes the rules of a resource that exists only if the caller asks for that.
  `Client::get_rdf` and `canonical_url` of `purrack-solid` are public.
- Add `purrack-atoauth`: the pure checks of the AT Protocol OAuth profile. It
  builds the metadata documents of the resource and authorization servers, checks
  the issuer of an account, PKCE with `S256`, client metadata and redirect URIs.
  It opens no socket and keeps no state.
- Add `purrack-sdjwt`: SD-JWT credentials by RFC 9901 in the compact form. An
  issuer hides claims at any depth, a holder presents the ones it chooses with a
  proof of its key, and a verifier checks both. It signs and checks with ES256.
  The host supplies any other algorithm and decides which key belongs to an
  issuer. A holder and a verifier check a credential against the metadata of its
  type, by draft 28 of SD-JWT VC.
- Add `purrack-status`: the status of a credential from a Token Status List by RFC
  10100, in the form of a JSON Web Token. It checks the signature before it
  decompresses the list, and the address, the times, the greatest age and the
  newest list seen at each use. It refuses another list of the same second as the
  one seen. The host fetches the list.
- Add `purrack-attestation`: person identification data of the EUDI Wallet as
  SD-JWT credentials, by Implementing Regulation (EU) 2024/2977 and PID Rulebook
  1.7, and the kinds of attestations by ETSI TS 119 472-1. A check of its own
  covers the rules that the errata of the Commission withdraw. It reads the
  certificate that the signed header names, gives its key, and checks its key
  usage and the role that it states by ETSI TS 119 412-6 and EN 319 412-5. It
  reads the signed lists of the providers of person identification data, of
  wallets, of wallet relying party access certificates, of public-sector
  attestations, and the list of registrars, by ETSI TS 119 602, annexes D to F,
  H and I, and checks their signature, scheme, next update and sequence number.
  It finds the listed authority that signed a certificate, such as the access
  certificate of a wallet relying party. It names whose certificate may state
  the status of a provider's data, and answers nothing past the next update. It
  checks neither a CRL nor OCSP. An issuer and a wallet are refused PID and a
  qualified or public-sector attestation that has no status list and is valid
  for more than 24 hours. A wallet reads the registration certificate of a
  relying party by ETSI TS 119 475, links it to the access certificate, and learns
  what a request asks for beyond the registration. It reads the signed request by
  OpenID4VP 1.0, and checks that the key of the access certificate signed it for
  this wallet and this exchange. It reads the registration certificate that the request
  carries in `verifier_info`, and the registrar-provided data beside it.
- Add `purrack-solid`: a Solid client that reads a WebID profile, its storage,
  containers, type indexes, the field `WAC-Allow` and the access control document
  that a resource's `acl` link names, and the walk to the WAC document that
  controls a resource, and the notification descriptions of a resource; it sends
  subscriptions to notification services and deliveries to an inbox, through the
  HTTP client of the host. It logs in with Solid-OIDC, and a session
  authenticates its requests to the origins that the caller names.
- Bound each request of `purrack-solid` in size and time, through `Fetch` of
  `purrack-exchange`. `Client::new` also takes the clock of the host, and each
  call that can send several requests has one deadline, which
  `Client::with_deadline` sets. `Client::with_max_body` sets the limit of
  `Client::get`. A read that needs only header fields takes a resource of any
  length. `ReadError::Exchange` holds a `FetchError`, and
  `Resource::status` gives the code as a `u16`. `Session` implements `Fetch` and
  no longer PurRDF's `HttpExchange`, so it cannot serve `SERVICE` or `LOAD`.
- Send writes with `purrack-solid`: `Client::write` takes a request of
  `purrack-write` and gives the outcome that the server states. `Verb` of
  `purrack-exchange` adds `PUT`, `PATCH` and `DELETE`, and replaces `Method` of
  `purrack-write`. A host sends each request once. `Outcome` takes a 205 as a success,
  which Community Solid Server answers for a change.
- Write access control documents with `purrack-solid`: `Client::access_target` finds
  the document of a resource with its version, and `Client::write_access` writes it
  under that condition. A WAC document for the root of a storage must give an agent
  `acl:Control`. `purrack-acl` refuses to write a triple term.
- Add `purrack-testkit`: an implementation of PurRDF's HTTP exchange that answers
  from a file and reports each request that the file lacks. It refuses a request
  whose `DPoP` proof has an ES256 signature that does not hold.
- Add the discovery responder of `purrack-identity`: the answer to each request for
  `/.well-known/atproto-did` and `/.well-known/did.json`, and the TXT record of a handle,
  as data that the host sends. The host still provides the sockets. The Spaces KEM key has
  its own purpose, which no signing request may use.
- Add `purrack-resolve`: the lookup of AT Protocol handles over DNS and HTTPS and
  of the documents of `did:plc` and `did:web`, through the host. It checks each
  redirect against the network and keeps "no answer" apart from "no account". It
  reads operation logs, sends new operations to the directory, applies identity
  events and answers eight methods of `com.atproto.identity`. Each call has one
  deadline for all its requests, and each request a limit for its body.
- Add `purrack-exchange`: the clock, entropy, TXT and HTTP request interfaces of a
  host, with a time limit and a body limit for each HTTP request, and the
  header fields `Link`, `WWW-Authenticate`, `ETag`, `Allow`, `Accept-Patch`,
  `Accept-Post` and `Accept-Put`.
- Add `purrack-notify`: the descriptions, subscriptions, channels and messages of
  the Solid Notifications Protocol, in the forms of the protocol and of Community
  Solid Server 7.3.1, and the events of a WebSocket channel over a connection of
  the host. It opens no connection.
- Add `purrack-oidc`: the steps of a Solid-OIDC login, for a person and for an
  agent, the Client ID Document of an application, DPoP proofs with `ES256`,
  signed by a key that the caller holds or by a P-256 key that the host holds
  in memory, and the claim checks of an ID token. It
  opens no connection.
- Add `purrack-acl`: Solid access control documents in WAC and ACP, the search
  for the document that controls a resource, and the local evaluation of both.
- Add `purrack-write`: the conditional requests that create, replace, patch and
  delete resources in a Solid pod, with typed refusals. It sends nothing.
- Add `purrack-repo`: the Merkle Search Tree of the AT Protocol, version 3
  commits, CAR files of whole repositories, slices whose changes are verified,
  proofs of a record or its absence, and the storage of the blocks in GTS files.
- Add `purrack-identity`: DID documents of the AT Protocol, public keys by role,
  the confirmation of handles, account status, the check of the host that may
  write, and `did:plc`: the replay of operation logs and new operations.
  A generated fixture holds the life of one synthetic account. A key signs only for
  the purposes that the host names, and a server gives the records of its own
  accounts. The crate signs with a key in memory and checks signatures, on P-256 and
  secp256k1.
- Add `purrack-atproto`: the AT Protocol data model in DRISL-CBOR and JSON,
  its identifiers, and the validation of records under pinned Lexicons.
- Offer code under MIT, Apache-2.0 or MulanPSL-2.0 and documentation under
  CC-BY-4.0.
- Add the contribution guide with the Contributor License Agreement, the
  security policy and the code of conduct.
- Check the license texts and the SPDX header of every file.
- Add the logo, the sharing cards, the brand guide and the roadmap.
