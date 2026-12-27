// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The interoperability cases of the protocol, in `tests/interop`.
//!
//! The specification rules where a case differs from it. The differences are
//! `RAW_BLOB`, `WELL_FORMED_LANGUAGES` and `has_long_authority`.

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_in_result,
    reason = "a failed step fails its test"
)]

use purrack_atproto::lexicon::Catalog;
use purrack_atproto::{
    AtIdentifier, AtUri, Cid, Data, DataError, Did, Handle, Limits, Nsid, Object, RecordKey, Tid,
};
use purrdf_lex::json::{self, Value};

macro_rules! case {
    ($path:literal) => {
        include_str!(concat!("interop/", $path))
    };
}

/// The cases give blobs a link to DRISL data, which the specification forbids.
/// This pair replaces that link by one to raw data.
const RAW_BLOB: [&str; 2] = [
    r#""ref":{"$link":"bafyreiclp443lavogvhj3d2ob2cxbfuscni2k5jk7bebjzg7khl3esabwq"}"#,
    r#""ref":{"$link":"bafkreiccldh766hwcnuxnf2wh6jgzepf2nlu2lvcllt63eww5p6chi4ity"}"#,
];

/// Cases that no full language check accepts. The Lexicon format asks only for
/// a well-formed tag, which these are.
const WELL_FORMED_LANGUAGES: &str = case!("syntax/language_parse_invalid.txt");

/// Whether this is the case of a valid NSID whose authority has 283 characters.
/// The specification permits 253.
fn has_long_authority(nsid: &str) -> bool {
    nsid.rsplit_once('.')
        .is_some_and(|(authority, _)| authority.len() == 283)
}

fn cases(text: &str) -> Vec<Value> {
    let Value::Array(ref mut cases) = json::read(text).expect("JSON cases") else {
        panic!("the cases are no array")
    };
    assert_ne!(cases.len(), 0, "no cases");
    std::mem::take(cases)
}

fn read(value: Option<&Value>) -> Result<Object, DataError> {
    Object::from_json(
        &json::write_compact(value.expect("a member")),
        Limits::DEFAULT,
    )
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

#[test]
fn data_has_the_same_bytes_and_identifier() {
    for case in cases(case!("data-model/data-model-fixtures.json")) {
        let object = read(case.get("json")).expect("valid data");
        let base64 = case
            .get("cbor_base64")
            .and_then(Value::as_str)
            .expect("bytes");
        let wrapped = Object::from_json(
            &format!(r#"{{"b":{{"$bytes":"{base64}"}}}}"#),
            Limits::DEFAULT,
        );
        let wrapped = wrapped.expect("base64 text");
        let Some(Data::Bytes(bytes)) = wrapped.get("b") else {
            panic!("no bytes")
        };
        assert_eq!(object.to_drisl(), *bytes);
        assert_eq!(
            Object::from_drisl(bytes, Limits::DEFAULT).as_ref(),
            Ok(&object)
        );
        assert_eq!(
            Object::from_json(&object.to_json(), Limits::DEFAULT).as_ref(),
            Ok(&object)
        );
        assert_eq!(
            Some(&*object.cid().to_string()),
            case.get("cid").and_then(Value::as_str)
        );
    }
}

#[test]
fn data_is_accepted_and_refused_alike() {
    for case in cases(case!("data-model/data-model-valid.json")) {
        read(case.get("json")).unwrap_or_else(|error| panic!("{:?}: {error}", case.get("note")));
    }
    for case in cases(case!("data-model/data-model-invalid.json")) {
        assert!(read(case.get("json")).is_err(), "{:?}", case.get("note"));
    }
}

fn load(document: &Object) -> Result<Catalog, String> {
    let mut catalog = Catalog::default();
    catalog
        .insert(&document.cid(), document)
        .map_err(|error| error.to_string())?;
    Ok(catalog)
}

#[test]
fn lexicons_are_accepted_and_refused_alike() {
    for case in cases(case!("lexicon/lexicon-valid.json")) {
        let document = read(case.get("lexicon")).expect("valid data");
        load(&document).unwrap_or_else(|error| panic!("{:?}: {error}", case.get("name")));
    }
    for case in cases(case!("lexicon/lexicon-invalid.json")) {
        let document = read(case.get("lexicon")).expect("valid data");
        assert!(load(&document).is_err(), "{:?}", case.get("name"));
    }
    for text in [
        case!("lexicon/catalog/permission-set.json"),
        case!("lexicon/catalog/procedure.json"),
        case!("lexicon/catalog/query.json"),
        case!("lexicon/catalog/record.json"),
        case!("lexicon/catalog/subscription.json"),
    ] {
        load(&Object::from_json(text, Limits::DEFAULT).expect("valid data")).expect("a Lexicon");
    }
}

/// Validate the record of a case. Return the pointer of a refusal.
fn validate(catalog: &Catalog, case: &Value, name: &str) -> Result<(), String> {
    let text = json::write_compact(case.get("data").expect("a record"));
    let text = text.replace(RAW_BLOB[0], RAW_BLOB[1]);
    let record =
        Object::from_json(&text, Limits::DEFAULT).unwrap_or_else(|error| panic!("{name}: {error}"));
    let collection = Nsid::new("example.lexicon.record").expect("an NSID");
    let key = case
        .get("rkey")
        .and_then(Value::as_str)
        .expect("a record key");
    let key = RecordKey::new(key).expect("a record key");
    let result = catalog.validate_record(&collection, &key, &record);
    result.map(|_| ()).map_err(|error| error.pointer())
}

#[test]
fn records_are_accepted_and_refused_alike() {
    let document = Object::from_json(case!("lexicon/catalog/record.json"), Limits::DEFAULT);
    let catalog = load(&document.expect("valid data")).expect("a Lexicon");
    for case in cases(case!("lexicon/record-data-valid.json")) {
        let name = case.get("name").and_then(Value::as_str).expect("a name");
        assert_eq!(validate(&catalog, &case, name), Ok(()), "{name}");
    }
    for mut case in cases(case!("lexicon/record-data-invalid.json")) {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .expect("a name")
            .to_owned();
        let data = case
            .get_mut("data")
            .and_then(Value::as_object_mut)
            .expect("a record");
        // Each case breaks one field. Those for `unknown` also lack the required
        // integer, which would hide the fault that they name.
        let field = data
            .keys()
            .find(|key| !["$type", "integer"].contains(&key.as_str()))
            .cloned();
        if field.is_some() && !data.contains_key("integer") {
            data.insert("integer", 1);
        }
        let expected = format!("/{}", field.as_deref().unwrap_or("integer"));
        let pointer = validate(&catalog, &case, &name).expect_err(&name);
        assert!(
            pointer.starts_with(&expected),
            "{name}: refused {pointer}, not {expected}"
        );
    }
}

#[test]
fn a_blob_with_a_link_to_data_is_the_one_refused_record() {
    let refused = cases(case!("lexicon/record-data-valid.json"));
    let refused: Vec<_> = refused
        .iter()
        .filter_map(|case| read(case.get("data")).err())
        .collect();
    assert_eq!(refused, [DataError::InvalidBlob("ref")]);
}

/// Whether a string with this format passes the validation of a record.
fn has_format(format: &str, text: &str) -> bool {
    let lexicon = format!(
        r#"{{"lexicon":1,"id":"org.example.text","defs":{{"main":{{"type":"record","key":"any","record":
        {{"type":"object","properties":{{"text":{{"type":"string","format":"{format}"}}}}}}}}}}}}"#
    );
    let lexicon = Object::from_json(&lexicon, Limits::DEFAULT).expect("valid data");
    let field = |name: &str, text: &str| (name.to_owned(), Data::String(text.to_owned()));
    let record = Object::new(vec![
        field("$type", "org.example.text"),
        field("text", text),
    ]);
    let key = RecordKey::new("a").expect("a record key");
    let collection = Nsid::new("org.example.text").expect("an NSID");
    load(&lexicon)
        .expect("a Lexicon")
        .validate_record(&collection, &key, &record.expect("valid data"))
        .is_ok()
}

macro_rules! format_cases {
    ($format:literal, $file:literal) => {
        for line in lines(include_str!(concat!(
            "interop/syntax/",
            $file,
            "_syntax_valid.txt"
        ))) {
            assert_eq!(
                has_format($format, line),
                !($format == "nsid" && has_long_authority(line)),
                "{}: {line:?}",
                $format
            );
        }
        for line in lines(include_str!(concat!(
            "interop/syntax/",
            $file,
            "_syntax_invalid.txt"
        ))) {
            assert!(!has_format($format, line), "{}: accepted {line:?}", $format);
        }
    };
}

#[test]
fn string_formats_are_accepted_and_refused_alike() {
    format_cases!("at-identifier", "atidentifier");
    format_cases!("at-uri", "aturi");
    format_cases!("cid", "cid");
    format_cases!("datetime", "datetime");
    format_cases!("did", "did");
    format_cases!("handle", "handle");
    format_cases!("language", "language");
    format_cases!("nsid", "nsid");
    format_cases!("record-key", "recordkey");
    format_cases!("tid", "tid");
    format_cases!("uri", "uri");
    for line in lines(case!("syntax/datetime_parse_invalid.txt")) {
        assert!(!has_format("datetime", line), "accepted {line:?}");
    }
    for line in lines(WELL_FORMED_LANGUAGES) {
        assert!(has_format("language", line), "refused {line:?}");
    }
}

#[test]
fn identifiers_keep_their_spelling() {
    fn check<T: std::str::FromStr + std::fmt::Display>(text: &str) {
        for line in lines(text) {
            let value = line
                .parse::<T>()
                .ok()
                .unwrap_or_else(|| panic!("refused {line:?}"));
            assert_eq!(value.to_string(), line);
        }
    }
    check::<AtIdentifier>(case!("syntax/atidentifier_syntax_valid.txt"));
    check::<AtUri>(case!("syntax/aturi_syntax_valid.txt"));
    check::<Did>(case!("syntax/did_syntax_valid.txt"));
    check::<Handle>(case!("syntax/handle_syntax_valid.txt"));
    let nsids: Vec<_> = lines(case!("syntax/nsid_syntax_valid.txt"))
        .filter(|line| !has_long_authority(line))
        .collect();
    check::<Nsid>(&nsids.join("\n"));
    check::<RecordKey>(case!("syntax/recordkey_syntax_valid.txt"));
    check::<Tid>(case!("syntax/tid_syntax_valid.txt"));
    for line in lines(case!("syntax/cid_syntax_valid.txt")).filter(|line| line.starts_with("bafy"))
    {
        // These name data in a codec that AT Protocol does not use.
        assert_eq!(line.parse::<Cid>(), Err(DataError::InvalidLink));
    }
}
