<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-exchange

What a protocol engine asks of its host, and the HTTP response header fields
that it reads as typed values. The crate opens no connection, reads no clock and
has no dependency.

```rust
use purrack_exchange::header;

// Two lines of the field `Link` in one response. The first is malformed.
let lines = [
    r#"<card.acl; rel="acl""#,
    r#"<card.acl>; rel="acl", <http://www.w3.org/ns/ldp#Resource>; rel="type""#,
];
let links: Vec<_> = lines.into_iter().filter_map(|line| header::link(line).ok()).flatten().collect();
let acl = links.iter().find(|link| link.relates("acl"));
assert_eq!(acl.map(header::Link::target), Some("card.acl"));

let tag = header::etag(r#""v1""#)?;
assert!(!tag.is_weak());
assert_eq!(tag.to_string(), r#""v1""#);
# Ok::<(), header::HeaderError>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Clock | The host gives the time in microseconds since the Unix epoch. It may repeat and run back |
| Entropy | The host fills a buffer with random bytes, or reports that it cannot |
| HTTP requests | The host makes each request of `Fetch` within the time limit and the body limit that the engine sets. It stops reading a body that is over its limit and returns `FetchError::TooLarge`, with the status and headers it read, never a shortened body. The time runs from the call to the last byte. It follows no redirect, and a host that followed none gives `None` or the exact text of the requested URL as the answering URL. It sends no request a second time by itself, since a write could then be made and reported as refused |
| TXT records | The host asks DNS and limits the time and the size of the answer. A name without records gives an empty list. No answer is an error, also on a host without DNS |
| Field lines | A function reads one line. A malformed line is refused whole, with the place of the fault. The other lines are not affected. A host that joins the lines with commas, as `fetch` does, loses that separation |
| Text | The host decodes the bytes of a value as UTF-8, or maps each byte to one character. Both give the same structure. An entity tag goes back in the encoding in which it came |
| Work | The work grows with the length of the value, almost in proportion. The host bounds that length |
| `Link` | RFC 8288. A target stays as it was written. A link without a relation is left out. A link with an anchor can speak for another resource, so `Link::relates` does not count it. `Link::has_relation` does, for a caller that compares the anchor itself |
| `WWW-Authenticate` | RFC 9110. A line can hold several challenges. A challenge that repeats a parameter is refused |
| `ETag` | RFC 9110, with the strong and the weak comparison |
| `Allow` | RFC 9110. The case of a method matters |
| `Accept-Patch`, `Accept-Post`, `Accept-Put` | A list of media ranges, as the Solid Protocol defines for `Accept-Put` |

The crate contains no HTTP client. It gives the interface `Fetch`, which a host implements.
