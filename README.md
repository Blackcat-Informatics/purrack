<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

<p align="center">
  <a href="./docs/social-preview.png">
    <img src="./docs/purrack-logo.svg" width="180" height="180" alt="Black cat carrying a server rack with four colored units">
  </a>
</p>

<h1 align="center">purrack</h1>

<p align="center"><strong>Serve yourself.</strong></p>

purrack is the PurRDF RACK: Resources, Attestations, Codecs and Kernels. It is
the home of the programs that put a person's own data, identity and credentials
on a host that the person controls. They build on
[PurRDF](https://github.com/Blackcat-Informatics/purrdf), the RDF 1.2 toolkit of
[Blackcat Informatics® Inc.](https://blackcatinformatics.ca/)

**The four programs do not exist yet.** The first parts of the personal server
and the Solid client do, as libraries that the table below lists. The repository
has no release, and its crates are not on a registry. The [roadmap](#roadmap)
states what the work aims for.

| Letter | Subject |
| --- | --- |
| **R**esources | Posts, media, pod documents and the RDF views of them |
| **A**ttestations | Identities, grants, signed records and wallet credentials |
| **C**odecs | The exact native bytes of each protocol, and the archives that carry them |
| **K**ernels | Portable protocol engines that leave network, clock, entropy and keys to the host |

| Crate | Content |
| --- | --- |
| [`purrack-archive`](crates/purrack-archive/README.md) | The export of a Solid container to a GTS container archive, with a new observation for each change, and its restore to a pod |
| [`purrack-atoauth`](crates/purrack-atoauth/README.md) | The pure checks of the AT Protocol OAuth profile: metadata documents, issuer binding, PKCE, client metadata and redirect URIs |
| [`purrack-atproto`](crates/purrack-atproto/README.md) | The AT Protocol data model, its identifiers and Lexicon validation |
| [`purrack-exchange`](crates/purrack-exchange/README.md) | The clock, the random source, the TXT lookup and the bounded HTTP request that a host supplies, and typed HTTP header fields |
| [`purrack-identity`](crates/purrack-identity/README.md) | AT Protocol accounts: DID documents, public keys, handles, the host that may write and `did:plc` operation logs |
| [`purrack-resolve`](crates/purrack-resolve/README.md) | The lookups of AT Protocol handles, DID documents and operation logs through the network of the host, new operations, identity events and the answers to the identity methods of XRPC |
| [`purrack-repo`](crates/purrack-repo/README.md) | AT Protocol repositories: the tree of records, signed commits, CAR files, slices, proofs and storage in GTS |
| [`purrack-solid`](crates/purrack-solid/README.md) | A Solid client that reads pods: profiles, storages, containers, type indexes, access control and notification descriptions, sends conditional writes, patches and access control documents, subscriptions and inbox deliveries, and logs in |
| [`purrack-testkit`](crates/purrack-testkit/README.md) | Test support: an HTTP exchange that answers from a file |
| [`purrack-notify`](crates/purrack-notify/README.md) | Solid Notifications descriptions, subscription requests, channels and messages, and the events of a channel over a connection of the host |
| [`purrack-oidc`](crates/purrack-oidc/README.md) | The steps of a Solid-OIDC login, DPoP proofs signed by a key that the caller holds or a P-256 key in memory, and the checks of an ID token |
| [`purrack-acl`](crates/purrack-acl/README.md) | Solid access control documents, WAC and ACP, read, written and evaluated locally |
| [`purrack-write`](crates/purrack-write/README.md) | The requests that write to a Solid pod, N3 Patch documents and the checks made before a request is sent |
| [`purrack-sdjwt`](crates/purrack-sdjwt/README.md) | SD-JWT credentials with selective disclosure (RFC 9901): issued, held, presented and verified, with ES256 or signatures from the host, and checked against the metadata of their type |
| [`purrack-attestation`](crates/purrack-attestation/README.md) | Attestations and person identification data of the EUDI Wallet, as SD-JWT credentials, the signed trusted lists of TS 119 602, and the signed request and registration certificate of a relying party |
| [`purrack-status`](crates/purrack-status/README.md) | The status of a credential from a signed Token Status List (RFC 10100): its signature, address, age, order and range |

## Roadmap

This section states planned behavior. The crate table above lists what the
repository contains.

The goal is one personal server that starts from one file. A GTS archive holds
the owner's sites, applications and data, and the
[`purrdf serve`](https://github.com/Blackcat-Informatics/purrdf/blob/main/crates/cli/README.md#serve)
command of PurRDF is to open all of it, under a policy that the host supplies.

```sh
purrdf serve yoursocial.gts --policy host.json --port 8080
```

The owner keeps the keys. Independent clients reach the same account through
open protocols, so the account must stay usable after every bundled application
is replaced or removed.

### The four programs

| Program | Aim |
| --- | --- |
| Personal server | An AT Protocol personal data server for one owner, with static sites, a browser composer and an admin console |
| Solid pod server | A pod that independent Solid clients can discover, read and change, with access control and notifications |
| EU Digital Identity Wallet host | The wallet, issuer and verifier roles, each authorized separately and tested against independent peers |
| Solid client | Access to any pod, with the same behavior in Rust, Python, JavaScript with WebAssembly, and C |

### The order of the work

An item can build on the items above it. The programs can advance side by side.

**Shared base**

1. One host exchange for HTTP, clock and entropy, with recorded exchanges for tests
2. The AT Protocol data model, identifiers and Lexicon validation, which
   `purrack-atproto` provides

**Personal server**

1. Resolution of DIDs and handles, and proof that this host may serve the account
2. Signed repositories in GTS, with native CAR exports and proofs
3. OAuth for independent clients, with permissions that the owner can revoke
4. Record writes and media over XRPC
5. An example archive with a composer, an admin console and two sites
6. Repository sync, relay discovery and a stream that a subscriber can replay
7. RDF 1.2 views tied to repository revisions, with SPARQL and Graph Store HTTP
8. External AppViews, local feeds and a choice of moderation
9. Private Spaces, kept apart from the public stream
10. Recovery on a clean machine, and migration to and from an independent server

**Solid**

1. Client reads: WebID profile, storage, containers and type indexes
2. Client login with Solid-OIDC and DPoP
3. Client writes, access control documents and notifications
4. Bindings for each language, and export of a pod container to GTS
5. An OpenID Connect provider with a Solid-OIDC profile
6. The pod server, with conditional writes, access control and notifications

**Wallet**

1. An age presentation and a company mandate in a test host
2. Presentation checks and scoped operations on the running server
3. Native SD-JWT VC and ISO mdoc credentials, with trust, device and status checks
4. Issuance, approval, and remote and nearby presentation
5. Wallet history, erasure, safe migration and qualified signatures
6. Catalogue, authentic-source and scheme-specific behavior, where it applies
7. Tests of a complete wallet host against the EU cases

A separate line of research aims to prove a bounded SPARQL answer over private
RDF without disclosing the records behind it.

### Limits

- A test pass certifies nothing. Certification of a wallet belongs to the
  competent bodies and covers a complete solution.
- Views of the whole network come from an external AppView. A local feed must
  state the sources that it covers.
- One archive has one active writer. A stale copy must not become a second one.
- The protocol engines build for WebAssembly. The host supplies the network,
  storage, clock, entropy and keys.

The GitHub issues of this repository hold the acceptance criteria and the state
of each item.

## Run the gates

Install Git, GNU Make, Python 3.11 or later, Node.js 24 or later and
[rustup](https://rustup.rs/), which installs the compiler that
`rust-toolchain.toml` names. The crates support Rust 1.101 and later.

| Command | Scope |
| --- | --- |
| `make policy` | Compare the license texts and the third-party files with their reviewed digests, check that the two sharing card images are PNG images and that the SPDX header of every other file declares the expected license and no other, and test the checker |
| `make rust` | Check the format, run Clippy and run the tests |
| `make wasm` | Check that the libraries build without a host, and run the same tests as WebAssembly |
| `make check` | Run the three above |
| `make precommit` | Run `make policy`, the format check and the prose checks. The tracked commit hook runs this |

Enable the commit hook once per clone.

```sh
git config core.hooksPath .githooks
```

The prose checks need `text-check` and `prose-check`, which are internal
tools of Blackcat Informatics®. Without them, leave the hook off and run
`make check`. The [checks workflow](.github/workflows/checks.yml) runs the
same commands on every pull request, and skips the build if a change
touches only Markdown at the root or directly in `.github/`, the issue forms or
the citation record.

## Glossary

| Term | Meaning |
| --- | --- |
| AT Protocol | The open protocol for social applications in which a personal data server holds each account's records |
| AppView | An AT Protocol service that builds feeds and threads from the records of many accounts |
| Attestation | A signed statement of attributes of a person or a company, which a wallet holds and presents |
| CAR | The archive format in which the AT Protocol exports a repository |
| CID | A content identifier: a digest of some bytes, with a code for their kind |
| DID | A decentralized identifier, the lasting name of an AT Protocol account |
| DPoP | A proof that the sender of an access token holds the key to which the token is bound |
| DRISL | The deterministic form of CBOR in which AT Protocol data is hashed and signed |
| EU Digital Identity Wallet | The wallet for identity data and attestations that the European Union's eIDAS regulation defines |
| GTS | The archive format that PurRDF reads and writes, in which content is addressed by its digest |
| Lexicon | A schema of the AT Protocol, which names and describes the records of a collection or an endpoint |
| PID | Person identification data: the attestation of a person's identity that an EU Member State provides |
| Pod | A personal data store of Solid, whose resources lie in containers below the root of a storage |
| Relay | An AT Protocol service that collects the changes of many personal data servers |
| SD-JWT | A signed credential whose holder chooses which claims a verifier sees |
| Solid | The specifications for personal data stores, called pods, that applications read and write with their owner's permission |
| Space | An AT Protocol area for restricted records, with its own members and synchronization |
| Token Status List | A signed list of bits in which an issuer states for each of its credentials whether it is revoked or suspended |
| Type index | A Solid document that says where the resources of a class are |
| WebID | A web address that identifies a person or an agent, and leads to a profile |
| XRPC | The HTTP convention for calls between AT Protocol clients and servers |
| Code terms | The choice of `MIT OR Apache-2.0 OR MulanPSL-2.0` that covers every file except documentation and the license texts |
| Documentation terms | `CC-BY-4.0`, which covers Markdown files, issue forms and the citation record |
| SPDX header | The two comment lines at the top of a file that name its copyright holder and its license |
| CLA | The Contributor License Agreement that the [contribution guide](CONTRIBUTING.md#contributor-license-agreement) refers to |

## Contribute

Read the [contribution guide](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md)
and [security policy](SECURITY.md). See the [changelog](CHANGELOG.md) and
[citation record](CITATION.cff). The [brand guide](docs/BRAND.md) covers the logo
and the sharing cards.

## License

Choose [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE) or
[MulanPSL-2.0](LICENSE-MULAN) for code. Documentation uses
[CC-BY-4.0](LICENSES/CC-BY-4.0.txt). [Licensing](LICENSING.md) states the
full terms, including commercial licenses. [Provenance](PROVENANCE.md) records
the origin of the material.
