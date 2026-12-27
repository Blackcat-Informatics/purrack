<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-atproto

The data layer of the [AT Protocol](https://atproto.com/specs/atp): its
[data model](https://atproto.com/specs/data-model), its identifiers and the
validation of records under [Lexicons](https://atproto.com/specs/lexicon).

The crate reads no clock, file or network. The caller passes the time, the
Lexicons and the bytes, so a native build and a WebAssembly build give the same
results.

```rust
use purrack_atproto::lexicon::Catalog;
use purrack_atproto::{Limits, Object, TidAllocator};

let lexicon = Object::from_json(
    r##"{"lexicon": 1, "id": "org.example.note", "defs": {"main": {
        "type": "record", "key": "tid",
        "record": {"type": "object", "required": ["text"], "properties": {
            "text": {"type": "string", "maxGraphemes": 300},
            "about": {"type": "ref", "ref": "com.atproto.repo.strongRef"}
        }}
    }}}"##,
    Limits::DEFAULT,
)?;
let mut catalog = Catalog::default();
let collection = catalog.insert(&lexicon.cid(), &lexicon)?;

let note = Object::from_json(
    r#"{"$type": "org.example.note", "text": "Café", "about": {"uri": "at://example.com"}}"#,
    Limits::DEFAULT,
)?;
let key = TidAllocator::new(7, None)?.allocate(1_700_000_000_000_000)?;
let report = catalog.validate_record(&collection, &key.into(), &note)?;

// The catalog lacks the schema of the field `about`, and the report says so.
let unknown: Vec<_> = report.unvalidated.iter().map(ToString::to_string).collect();
assert_eq!(unknown, ["com.atproto.repo.strongRef"]);

// The bytes that a signature or a content identifier covers.
assert_eq!(Object::from_drisl(&note.to_drisl(), Limits::DEFAULT)?, note);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Contract

| Subject | Rule |
| --- | --- |
| Bytes | `Object::from_drisl` accepts exactly the bytes that `Object::to_drisl` writes: one map in deterministic CBOR, with integers of 64 signed bits, tag 42 for links and no floats |
| JSON | `Object::from_json` refuses a repeated name, a fraction and an integer beyond 64 bits. A number such as `1.0` is the integer that it equals |
| Fields | Unknown fields, nulls and repeated array items are kept. The order of names is that of DRISL-CBOR |
| Links | A link is a version 1 CID with SHA-256 and the codec DRISL or raw. A blob reference needs a raw link |
| Work | `Limits` bounds the length and the nesting of the input. Validation follows the data and never a chain of schemas, so its work grows with the record |
| Identifiers | Each identifier keeps its spelling. `normalized` gives the form for comparison |
| Lexicons | The caller pins each Lexicon by the CID of its document. The crate fetches none |
| Unknown types | A type is no error if the catalog lacks its schema, an open union does not list it, or it stands in a field that the schema calls `unknown` or does not name. The report names it |

A permission set, an endpoint or a space type is checked when its Lexicon is
loaded. The crate does not interpret permissions and does not validate the
parameters or bodies of requests.

## Differences from the interoperability cases

The tests run the
[interoperability cases](https://github.com/bluesky-social/atproto-interop-tests)
of the protocol. Its specification rules where they differ.

- The cases for records give blobs a link with the codec DRISL. The data model
  requires the codec raw, so the tests exchange that link.
- The cases list language tags with a repeated part as well-formed but not
  valid. The string format asks for a well-formed tag, so they are accepted.
- One NSID that the cases call valid has an authority of 283 characters. The
  specification permits 253, so this crate refuses it.
