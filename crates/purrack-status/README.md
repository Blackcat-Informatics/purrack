<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-status

The status of a credential, read from a Token Status List by
[RFC 10100](https://www.rfc-editor.org/rfc/rfc10100.html), in the form of a JSON Web Token.

An issuer publishes one signed list for many credentials. A credential names the address of its
list and an index in it. A verifier fetches the list, checks it and reads the bits at the index.

| Step | Call | Result |
| --- | --- | --- |
| Read the claim `status` of a checked credential | [`Reference::of`] | The address of the list and the index, or `None` without the claim |
| Read the signed list that the host fetched | [`StatusListToken::read`] | A list whose signature holds |
| Ask for the status, at each use | [`StatusListToken::status`] | A [`Status`], if the list is fresh enough |
| Decide when to fetch again | [`StatusListToken::is_due`] | Yes or no |

## What the caller supplies

| Subject | Rule |
| --- | --- |
| The list | The crate sends no request. The caller fetches the address and limits the redirects, the time and the size of the answer |
| The signature | The check in [`Trust`] verifies it, and decides that the key may state the status of the credentials of one issuer, [`Trust::credential_issuer`] |
| The issuer of the credential | A name that the caller gives to the issuer whose signature it checked, the same in [`Reference::of`] and [`Trust`] |
| The time | [`Freshness::now`]. A verifier without a network needs a clock that the presenter cannot set |
| The greatest age | [`Freshness::max_age`]. It holds even if the issuer gives the list a later end. [`Freshness::leeway`] is added to it |
| The newest list seen | [`Freshness::newest`]. The crate keeps nothing, so the caller keeps the [`Head`] of the latest list for each address and issuer of credentials, where a restored backup does not reset it. Keep it after each answer with a status, also `Invalid`, and after `NoSuchIndex` |

## Rules

- No error is a statement that a credential is valid. That includes an index past the end of the
  list, a list that cannot be read, and one that is too old.
- A status adds to the checks of the credential. An expired credential stays expired.
- The signature is checked before the list is decompressed. A list that grows past
  [`Trust::max_list_bytes`] is refused.
- `sub` must be the address in the credential, byte for byte.
- A list that was read for the credentials of one issuer gives no status for those of another,
  even at the same address.
- The time is checked at each call of [`StatusListToken::status`], so a kept list ends too.
- A token with the claim `aud` is refused.
- A time is a whole number of seconds. A fraction is refused, and so is a `ttl` of 0.
- No `Debug` output shows an address, an index or a status.

Two lists with the same `iat` cannot be put in order. With the head of one, the other is refused
unless its statuses are the same. Either can be the one with the later revocation, so after
`Inconsistent` fetch again, and do not take the kept list as confirmed. A caller that keeps no head
accepts both.

## Limits

The crate reads no list in the form of a CBOR Web Token, no identifier list of ISO mdoc and no W3C
Bitstring Status List. It makes no list, and it does not read the aggregation of lists.

## Example

```rust
use purrack_exchange::UnixTime;
use purrack_status::{Freshness, Reference, Status, StatusError, StatusListToken, Trust};
use purrdf_lex::json::Object;

# // The signature in this token is only the word `issuer`.
# let fetched = "eyJhbGciOiJFUzI1NiIsInR5cCI6InN0YXR1c2xpc3Qrand0In0.\
# eyJzdWIiOiJodHRwczovL3N0YXR1cy5leGFtcGxlLzEiLCJpYXQiOjE3OTAwMDAwMDAsInN0YXR1c19saXN0Ijp7\
# ImJpdHMiOjEsImxzdCI6ImVOcmJ1UmdBQWhjQlhRIn19.aXNzdWVy";
let list = Object::new().with("idx", 3_u64).with("uri", "https://status.example/1");
let claims = Object::new().with("status", Object::new().with("status_list", list));
let reference = Reference::of(&claims, "https://issuer.example")?.ok_or(StatusError::Reference)?;

let trust = Trust {
    algorithms: &["ES256"],
    credential_issuer: "https://issuer.example",
    issuer: &|token| token.signature() == b"issuer",
    max_list_bytes: 1 << 20,
};
let token = StatusListToken::read(fetched, &trust)?;
let freshness = Freshness {
    now: UnixTime::from_micros(1_790_000_060_000_000),
    leeway: 60,
    max_age: 86_400,
    newest: None,
};
assert_eq!(token.status(&reference, &freshness)?, Status::Invalid);
# Ok::<(), StatusError>(())
```
