// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Records of a Bluesky and of another collection, from bytes to validation.
//!
//! The Python packages dag-cbor 0.3.3 and, for the post, libipld 3.3.2 produced
//! the expected bytes. The Lexicons are written for these tests. Those named
//! after Bluesky state only the fields that the cases use.

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_in_result,
    reason = "a failed step fails its test"
)]

use purrack_atproto::lexicon::{Catalog, Violation};
use purrack_atproto::{Data, DataError, Limits, Nsid, Object, RecordKey, StrongRef};

/// The form of `app.bsky.feed.post`.
const POST_LEXICON: &str = r##"{"lexicon":1,"id":"app.bsky.feed.post","defs":{"main":{"type":"record","key":"tid","record":{"type":"object","required":["text","createdAt"],"properties":{"text":{"type":"string","maxLength":3000,"maxGraphemes":300},"facets":{"type":"array","items":{"type":"ref","ref":"app.bsky.richtext.facet"}},"reply":{"type":"ref","ref":"#replyRef"},"embed":{"type":"union","refs":["app.bsky.embed.images"]},"langs":{"type":"array","maxLength":3,"items":{"type":"string","format":"language"}},"createdAt":{"type":"string","format":"datetime"}}}},"replyRef":{"type":"object","required":["root","parent"],"properties":{"root":{"type":"ref","ref":"com.atproto.repo.strongRef"},"parent":{"type":"ref","ref":"com.atproto.repo.strongRef"}}}}}"##;

/// The form of `app.bsky.richtext.facet`.
const FACET_LEXICON: &str = r##"{"lexicon":1,"id":"app.bsky.richtext.facet","defs":{"main":{"type":"object","required":["index","features"],"properties":{"index":{"type":"ref","ref":"#byteSlice"},"features":{"type":"array","items":{"type":"union","refs":["#mention","#tag"]}}}},"mention":{"type":"object","required":["did"],"properties":{"did":{"type":"string","format":"did"}}},"tag":{"type":"object","required":["tag"],"properties":{"tag":{"type":"string","maxLength":640,"maxGraphemes":64}}},"byteSlice":{"type":"object","required":["byteStart","byteEnd"],"properties":{"byteStart":{"type":"integer","minimum":0},"byteEnd":{"type":"integer","minimum":0}}}}}"##;

/// The form of `com.atproto.repo.strongRef`.
const STRONG_REF_LEXICON: &str = r#"{"lexicon":1,"id":"com.atproto.repo.strongRef","defs":{"main":{"type":"object","required":["uri","cid"],"properties":{"uri":{"type":"string","format":"at-uri"},"cid":{"type":"string","format":"cid"}}}}}"#;

/// A Lexicon outside the Bluesky application.
const READING_LEXICON: &str = r##"{"lexicon":1,"id":"org.example.weather.reading","defs":{"main":{"type":"record","key":"any","record":{"type":"object","required":["station","quality"],"nullable":["quality"],"properties":{"station":{"type":"string","minLength":1},"celsiusTenths":{"type":"integer","minimum":-900,"maximum":700},"samples":{"type":"array","items":{"type":"integer"}},"raw":{"type":"bytes","maxLength":16},"previous":{"type":"cid-link"},"quality":{"type":"string"},"chart":{"type":"blob","accept":["image/*"],"maxSize":4096},"source":{"type":"union","refs":["#sensor"],"closed":true}}}},"sensor":{"type":"object","required":["model"],"properties":{"model":{"type":"string"}}}}}"##;

/// A record in JSON.
const POST: &str = r#"{"$type":"app.bsky.feed.post","text":"Café ☕ with @ana.example.com 👩‍👩‍👧 #thé","createdAt":"2026-12-27T14:00:00.000Z","langs":["fr","en"],"facets":[{"index":{"byteStart":15,"byteEnd":31},"features":[{"$type":"app.bsky.richtext.facet#mention","did":"did:plc:ewvi7nxzyoun6zhxrhs64oiz"}]},{"index":{"byteStart":51,"byteEnd":56},"features":[{"$type":"app.bsky.richtext.facet#tag","tag":"thé"}]}],"reply":{"root":{"uri":"at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3jzfcijpj2z2a","cid":"bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"},"parent":{"uri":"at://ana.example.com/app.bsky.feed.post/3jzfcijpj2z2a","cid":"bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"}},"futureField":[1,1,null]}"#;
/// Its bytes, spelled as a JSON object.
const POST_DRISL: &str = r#"{"cbor":{"$bytes":"p2R0ZXh0eDhDYWbDqSDimJUgd2l0aCBAYW5hLmV4YW1wbGUuY29tIPCfkanigI3wn5Gp4oCN8J+RpyAjdGjDqWUkdHlwZXJhcHAuYnNreS5mZWVkLnBvc3RlbGFuZ3OCYmZyYmVuZXJlcGx5omRyb290omNjaWR4O2JhZnlyZWlkZmF5dmZ1d3FhN3Fsbm9wZGppcXJ4enM2Ymxtb2V1NHJ1amNqdG5jaTViZWx1ZGlyejJhY3VyaXhGYXQ6Ly9kaWQ6cGxjOmV3dmk3bnh6eW91bjZ6aHhyaHM2NG9pei9hcHAuYnNreS5mZWVkLnBvc3QvM2p6ZmNpanBqMnoyYWZwYXJlbnSiY2NpZHg7YmFmeXJlaWRmYXl2ZnV3cWE3cWxub3Bkamlxcnh6czZibG1vZXU0cnVqY2p0bmNpNWJlbHVkaXJ6MmFjdXJpeDVhdDovL2FuYS5leGFtcGxlLmNvbS9hcHAuYnNreS5mZWVkLnBvc3QvM2p6ZmNpanBqMnoyYWZmYWNldHOComVpbmRleKJnYnl0ZUVuZBgfaWJ5dGVTdGFydA9oZmVhdHVyZXOBomNkaWR4IGRpZDpwbGM6ZXd2aTdueHp5b3VuNnpoeHJoczY0b2l6ZSR0eXBleB9hcHAuYnNreS5yaWNodGV4dC5mYWNldCNtZW50aW9uomVpbmRleKJnYnl0ZUVuZBg4aWJ5dGVTdGFydBgzaGZlYXR1cmVzgaJjdGFnZHRow6llJHR5cGV4G2FwcC5ic2t5LnJpY2h0ZXh0LmZhY2V0I3RhZ2ljcmVhdGVkQXR4GDIwMjYtMTItMjdUMTQ6MDA6MDAuMDAwWmtmdXR1cmVGaWVsZIMBAfY"}}"#;
const POST_CID: &str = "bafyreieqp4wellfeqvreozfey5oqhwmripul7sk3fiokykrbyw5hdvaziy";

/// A record in JSON.
const READING: &str = r#"{"$type":"org.example.weather.reading","station":"Montréal","celsiusTenths":-125,"samples":[3,3,1],"raw":{"$bytes":"AAECAw"},"previous":{"$link":"bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"},"quality":null,"chart":{"$type":"blob","ref":{"$link":"bafkreiccldh766hwcnuxnf2wh6jgzepf2nlu2lvcllt63eww5p6chi4ity"},"mimeType":"image/png","size":2048},"source":{"$type":"org.example.weather.reading#sensor","model":"X-1"},"largest":9223372036854775807,"smallest":-9223372036854775808}"#;
/// Its bytes, spelled as a JSON object.
const READING_DRISL: &str = r#"{"cbor":{"$bytes":"q2NyYXdEAAECA2UkdHlwZXgbb3JnLmV4YW1wbGUud2VhdGhlci5yZWFkaW5nZWNoYXJ0pGNyZWbYKlglAAFVEiBCWM//ePYTaXaXVj+SbJHl01dNLqJa5+2S1uv8I6OInmRzaXplGQgAZSR0eXBlZGJsb2JobWltZVR5cGVpaW1hZ2UvcG5nZnNvdXJjZaJlJHR5cGV4Im9yZy5leGFtcGxlLndlYXRoZXIucmVhZGluZyNzZW5zb3JlbW9kZWxjWC0xZ2xhcmdlc3Qbf/////////9ncXVhbGl0efZnc2FtcGxlc4MDAwFnc3RhdGlvbmlNb250csOpYWxocHJldmlvdXPYKlglAAFxEiBlBipaWgD8Ftc8aUQjfMvBWxxKcjRIkzaJHQkXQaI50GhzbWFsbGVzdDt//////////21jZWxzaXVzVGVudGhzOHw"}}"#;
const READING_CID: &str = "bafyreigjorvbseodqzldc65v2i4zhcpkm6xohma24h7rxsr5dtycqfnfiq";

fn object(json: &str) -> Object {
    Object::from_json(json, Limits::DEFAULT).unwrap_or_else(|error| panic!("{error}: {json}"))
}

fn catalog(lexicons: &[&str]) -> Catalog {
    let mut catalog = Catalog::default();
    for lexicon in lexicons.iter().copied().map(object) {
        catalog
            .insert(&lexicon.cid(), &lexicon)
            .expect("a valid Lexicon");
    }
    catalog
}

fn everything() -> Catalog {
    catalog(&[
        POST_LEXICON,
        FACET_LEXICON,
        STRONG_REF_LEXICON,
        READING_LEXICON,
    ])
}

fn validate(catalog: &Catalog, json: &str) -> Result<Vec<String>, (String, Violation)> {
    let record = object(json);
    let collection = Nsid::new(record.type_name().expect("a typed record")).expect("an NSID");
    let key = RecordKey::new("3jzfcijpj2z2a").expect("a record key");
    match catalog.validate_record(&collection, &key, &record) {
        Ok(report) => Ok(report.unvalidated.iter().map(ToString::to_string).collect()),
        Err(error) => Err((error.pointer(), error.violation().clone())),
    }
}

#[test]
fn records_have_the_independently_computed_bytes_and_identifier() {
    for (json, bytes, cid) in [
        (POST, POST_DRISL, POST_CID),
        (READING, READING_DRISL, READING_CID),
    ] {
        let record = object(json);
        let bytes = object(bytes);
        let Some(Data::Bytes(bytes)) = bytes.get("cbor") else {
            panic!("no bytes")
        };
        assert_eq!(record.to_drisl(), *bytes);
        assert_eq!(record.cid().to_string(), cid);
        assert_eq!(
            Object::from_drisl(bytes, Limits::DEFAULT).expect("valid bytes"),
            record
        );
        // Unknown fields, repeated items and nulls survive the way through JSON.
        assert_eq!(object(&record.to_json()), record);
        assert_eq!(validate(&everything(), json), Ok(vec![]));
    }
}

#[test]
fn facet_offsets_count_bytes_of_utf_8() {
    let post = object(POST);
    let text = post.text("text").expect("the text");
    let Some(Data::Array(facets)) = post.get("facets") else {
        panic!("no facets")
    };
    let marked = facets.iter().map(|facet| {
        let Data::Object(facet) = facet else {
            panic!("no facet")
        };
        let Some(Data::Object(index)) = facet.get("index") else {
            panic!("no index")
        };
        let at = |name| match index.get(name) {
            Some(&Data::Integer(at)) => usize::try_from(at).expect("an offset"),
            _ => panic!("no {name}"),
        };
        text.get(at("byteStart")..at("byteEnd"))
            .expect("character boundaries")
    });
    assert_eq!(marked.collect::<Vec<_>>(), ["@ana.example.com", "#thé"]);
}

#[test]
fn malformed_records_are_refused_at_the_broken_value() {
    let catalog = everything();
    let cases = [
        (
            POST,
            r#""byteStart":15"#,
            r#""byteStart":-1"#,
            "/facets/0/index/byteStart",
            Violation::Range,
        ),
        (
            POST,
            r#""byteStart":51,"#,
            "",
            "/facets/1/index/byteStart",
            Violation::Missing,
        ),
        (
            POST,
            r#""did":"did:plc"#,
            r#""did":"plc"#,
            "/facets/0/features/0/did",
            Violation::Format("did"),
        ),
        (
            POST,
            "2026-12-27T14",
            "2026-13-27T14",
            "/createdAt",
            Violation::Format("datetime"),
        ),
        (
            POST,
            r#"["fr","en"]"#,
            r#"["fr","en","de","it"]"#,
            "/langs",
            Violation::Length,
        ),
        (
            POST,
            r#""uri":"at://ana"#,
            r#""uri":"at://@ana"#,
            "/reply/parent/uri",
            Violation::Format("at-uri"),
        ),
        (READING, "-125", "-9000", "/celsiusTenths", Violation::Range),
        (
            READING,
            r#""quality":null,"#,
            "",
            "/quality",
            Violation::Missing,
        ),
        (
            READING,
            r#""quality":null"#,
            r#""quality":0"#,
            "/quality",
            Violation::Type("string"),
        ),
        (
            READING,
            r#""station":"Montréal""#,
            r#""station":null"#,
            "/station",
            Violation::Type("string"),
        ),
        (
            READING,
            "image/png",
            "text/plain",
            "/chart",
            Violation::MimeType,
        ),
        (READING, "2048", "8192", "/chart", Violation::BlobSize),
        (
            READING,
            "#sensor",
            "#other",
            "/source",
            Violation::ClosedUnion,
        ),
        (
            READING,
            "#sensor",
            "#main",
            "/source/$type",
            Violation::TypeName,
        ),
    ];
    for (json, from, to, pointer, violation) in cases {
        let broken = json.replacen(from, to, 1);
        assert_ne!(broken, json, "{from} is absent");
        assert_eq!(
            validate(&catalog, &broken),
            Err((pointer.to_owned(), violation)),
            "{to}"
        );
    }
}

#[test]
fn unknown_types_are_reported_and_not_refused() {
    // A Lexicon that the catalog lacks, for a whole record and for a part.
    assert_eq!(
        validate(&catalog(&[]), POST),
        Ok(vec!["app.bsky.feed.post".to_owned()])
    );
    assert_eq!(
        validate(&catalog(&[POST_LEXICON, STRONG_REF_LEXICON]), POST),
        Ok(vec!["app.bsky.richtext.facet".to_owned()])
    );
    // A type that the open union does not list, and one it lists without a
    // schema in the catalog.
    for name in ["org.example.embed#poll", "app.bsky.embed.images"] {
        let embed = format!(r#"{{"embed":{{"$type":"{name}"}},"text""#);
        let post = POST.replacen(r#"{"$type":"app.bsky.feed.post","text""#, &embed, 1);
        let post = post.replacen('{', r#"{"$type":"app.bsky.feed.post","#, 1);
        assert_eq!(validate(&everything(), &post), Ok(vec![name.to_owned()]));
    }
}

#[test]
fn types_that_no_schema_describes_are_reported() {
    let lexicon = r#"{"lexicon":1,"id":"org.example.open","defs":{"main":{"type":"record","key":"any",
        "record":{"type":"object","properties":{"any":{"type":"unknown"},"file":{"type":"blob"}}}}}}"#;
    let catalog = catalog(&[lexicon]);
    let typed = r#"{"$type":"org.example.part","inner":{"$type":"org.example.inner"}}"#;
    let blob = |more: &str| {
        let link = "bafkreiccldh766hwcnuxnf2wh6jgzepf2nlu2lvcllt63eww5p6chi4ity";
        format!(
            r#"{{"$type":"blob","ref":{{"$link":"{link}"}},"mimeType":"a/b","size":1,"more":{more}}}"#
        )
    };
    for (fields, expected) in [
        (format!(r#""any":{typed}"#), &["org.example.part"][..]),
        (
            format!(r#""any":{{"list":[1,{typed}]}}"#),
            &["org.example.part"],
        ),
        (format!(r#""extra":{typed}"#), &["org.example.part"]),
        (format!(r#""extra":{}"#, blob(typed)), &["org.example.part"]),
        (format!(r#""file":{}"#, blob(typed)), &["org.example.part"]),
        (format!(r#""file":{}"#, blob("1")), &[]),
        (r#""any":{"a":1},"extra":[null]"#.to_owned(), &[]),
    ] {
        let record = format!(r#"{{"$type":"org.example.open",{fields}}}"#);
        let expected = expected.iter().map(ToString::to_string).collect();
        assert_eq!(validate(&catalog, &record), Ok(expected), "{fields}");
    }
}

#[test]
fn a_definition_may_contain_itself() {
    let lexicon = r##"{"lexicon":1,"id":"org.example.tree","defs":{
        "main":{"type":"record","key":"any","record":{"type":"object","properties":{"root":{"type":"ref","ref":"#node"}}}},
        "node":{"type":"object","required":["n"],"properties":{"n":{"type":"integer","const":1,"default":1},
            "next":{"type":"ref","ref":"#node"}}}}}"##;
    let catalog = catalog(&[lexicon]);
    let record = |leaf: i64| {
        let (open, close) = (r#"{"n":1,"next":"#.repeat(40), "}".repeat(40));
        format!(r#"{{"$type":"org.example.tree","root":{open}{{"n":{leaf}}}{close}}}"#)
    };
    assert_eq!(validate(&catalog, &record(1)), Ok(vec![]));
    let place = format!("/root{}/n", "/next".repeat(40));
    assert_eq!(
        validate(&catalog, &record(2)),
        Err((place, Violation::NotListed))
    );
}

#[test]
fn a_blob_of_the_deprecated_form_is_read_and_reported() {
    let blob = r#"{"cid":"bafkreiccldh766hwcnuxnf2wh6jgzepf2nlu2lvcllt63eww5p6chi4ity","mimeType":"image/png"}"#;
    let record = object(&format!(
        r#"{{"$type":"org.example.weather.reading","station":"a","quality":null,"chart":{blob}}}"#
    ));
    let collection = Nsid::new("org.example.weather.reading").expect("an NSID");
    let key = RecordKey::new("a").expect("a record key");
    let report = everything()
        .validate_record(&collection, &key, &record)
        .expect("a valid record");
    assert!(report.legacy_blob && report.is_complete());
}

#[test]
fn a_collection_restricts_its_record_keys() {
    let record = object(POST);
    let collection = Nsid::new("app.bsky.feed.post").expect("an NSID");
    let key = RecordKey::new("self").expect("a record key");
    let error = everything()
        .validate_record(&collection, &key, &record)
        .expect_err("not a TID");
    assert_eq!(*error.violation(), Violation::RecordKey);
}

#[test]
fn a_lexicon_is_pinned_to_one_version() {
    let first = object(READING_LEXICON);
    let second = object(&READING_LEXICON.replacen("4096", "8192", 1));
    let mut catalog = Catalog::default();
    assert!(catalog.insert(&second.cid(), &first).is_err());
    let id = catalog
        .insert(&first.cid(), &first)
        .expect("the pinned version");
    assert!(catalog.insert(&second.cid(), &second).is_err());
    assert_eq!(catalog.version(&id), Some(&first.cid()));
}

#[test]
fn a_reference_to_a_definition_without_a_value_is_refused() {
    let lexicon = READING_LEXICON.replacen(
        r#""type":"object","required":["model"],"properties":{"model":{"type":"string"}}"#,
        r#""type":"token""#,
        1,
    );
    let error = validate(&catalog(&[&lexicon]), READING).expect_err("a token has no value");
    assert!(matches!(error, (pointer, Violation::Definition(_)) if pointer == "/source"));
}

#[test]
fn a_strong_reference_needs_a_uri_and_a_permitted_cid() {
    let cid = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a";
    let uri = "at://Ana.Example.com/app.bsky.feed.post/3jzfcijpj2z2a";
    let read = |uri: &str, cid: &str| {
        StrongRef::try_from(&object(&format!(r#"{{"uri":"{uri}","cid":"{cid}"}}"#)))
    };
    let reference = read(uri, cid).expect("a strong reference");
    assert_eq!(
        (reference.uri.to_string(), reference.cid.to_string()),
        (uri.into(), cid.into())
    );
    assert!(read(uri, "zdj7WhuEjrB52m1BisYCtmjH1hSKa7yZ3jEZ9JcXaFRD51wVz").is_err());
    assert!(read("https://example.com", cid).is_err());
    // The same digest with an unused bit set.
    assert!(read(uri, &cid.replace("rz2a", "rz2b")).is_err());
}

#[test]
fn a_blob_needs_a_raw_link() {
    let post = READING.replacen("bafkrei", "bafyrei", 1);
    let error = Object::from_json(&post, Limits::DEFAULT).expect_err("a DRISL link");
    assert_eq!(error, DataError::InvalidBlob("ref"));
}
