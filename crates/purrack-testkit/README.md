<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-testkit

Test support for the crates of this repository. `Replay` implements the HTTP
exchange of [`purrdf-sparql-eval`](https://docs.rs/purrdf-sparql-eval), through which
SPARQL `SERVICE` and `LOAD` send their requests. It answers from a file, opens no
connection, and fails for each request that the file lacks.

```rust
use purrack_testkit::Replay;
use purrdf_sparql_eval::{HttpGraphResolver, GraphResolver, GraphResolveRequest};

let replay = Replay::from_json(r#"{"exchanges": [{
    "request": {
        "method": "GET",
        "target": "https://cat.test/card",
        "headers": [["accept", "text/turtle"]]
    },
    "response": {"status": 404}
}]}"#)?;

let decoder = |_: &[u8], _: &str, _: &str| Err("no parser here".to_owned());
let load = HttpGraphResolver::new(&replay, decoder, "text/turtle");
let request = GraphResolveRequest { iri: "https://cat.test/card", stop: None };
assert!(load.resolve(request).is_err());
replay.finish()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## The file

The file is a JSON object with the list `exchanges`. Its other members, such as the
license terms, are ignored. An unknown member within an exchange is refused, and so is
a name that an object has twice.

| Member of an exchange | Content |
| --- | --- |
| `request` | `method`, `target`, `headers` and a body |
| `response` | `status`, `headers`, a body, and `finalUrl` if the host followed a redirect |
| `transport` | In place of `response`: the message of a host that reached no server |

`headers` is a list of pairs of a name and a value. The body is the text `body` or
the hexadecimal digits `bodyHex`, and is empty without them.

## Contract

| Subject | Rule |
| --- | --- |
| Matching | The method, the target, all headers in their order and the body. The case of a header name does not count. The time limit of the request is not compared |
| `DPoP` proofs | A request whose `DPoP` header is a proof must carry a signature that holds for the P-256 key in the header of that proof. Otherwise the request fails as not recorded, and `Replay::finish` reports it |
| Order | Each exchange answers once. Equal requests get their answers in the order of the file |
| A request that is not recorded | It fails, and `Replay::finish` reports it even if the caller hid the failure |
| A recorded request that never came | `Replay::finish` reports it |
| Stop signal | A signal that has fired ends a request before it is matched, and `Replay::finish` does not report that request |
| Messages | They name the part that differs and show no header value or body. They show the whole target, so record no real credential in it |

`Replay` certifies no workspace, so an evaluator with a bounded workspace refuses a
request before the replay sees it. The file cannot express a redirect whose target the
host hides, or a request that the host denies.

Use the crate only as a development dependency.
