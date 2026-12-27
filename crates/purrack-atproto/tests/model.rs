// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The bounds of the data model and of the identifiers.

use purrack_atproto::{
    AtUri, Data, DataError, Did, Limits, Nsid, Object, RecordKey, Tid, TidAllocator, TidError,
};

fn drisl(bytes: &[u8]) -> Result<Object, DataError> {
    Object::from_drisl(bytes, Limits::DEFAULT)
}

fn json(text: &str) -> Result<Object, DataError> {
    Object::from_json(text, Limits::DEFAULT)
}

#[test]
fn prohibited_cbor_is_refused() {
    // Each value stands in the map {"a": value}.
    let field = |value: &[u8]| drisl(&[b"\xa1\x61a", value].concat());
    assert!(field(b"\x01").is_ok());
    assert_eq!(field(b"\xf9\x3c\x00"), Err(DataError::Float));
    assert_eq!(field(b"\xf7"), Err(DataError::Simple(23)));
    assert_eq!(field(b"\xc1\x01"), Err(DataError::Tag(1)));
    // A link is a zero byte, version 1, the codec, SHA-256, its length and 32 bytes.
    let link = |head: [u8; 5], digest: usize| {
        let content = [&head[..], &vec![7; digest]].concat();
        let length = u8::try_from(content.len()).expect("a short link");
        field(&[b"\xd8\x2a\x58", &[length][..], &content].concat())
    };
    assert!(link([0, 1, 0x71, 0x12, 32], 32).is_ok());
    for (head, digest) in [
        ([1, 1, 0x71, 0x12, 32], 32),
        ([0, 0, 0x71, 0x12, 32], 32),
        ([0, 1, 0x70, 0x12, 32], 32),
        ([0, 1, 0x71, 0x13, 32], 32),
        ([0, 1, 0x71, 0x12, 31], 32),
        ([0, 1, 0x71, 0x12, 32], 31),
        ([0, 1, 0x71, 0x12, 32], 33),
    ] {
        assert_eq!(link(head, digest), Err(DataError::InvalidLink), "{head:?}");
    }
    assert_eq!(
        field(b"\x1b\x80\0\0\0\0\0\0\0"),
        Err(DataError::IntegerRange)
    );
    assert_eq!(
        field(b"\x3b\x80\0\0\0\0\0\0\0"),
        Err(DataError::IntegerRange)
    );
    assert_eq!(drisl(b"\xa1\x01\x01"), Err(DataError::KeyNotAString));
    assert_eq!(drisl(b"\x80"), Err(DataError::NotAnObject));
    assert_eq!(
        drisl(b"\xa1\x65$link\x61a"),
        Err(DataError::ReservedKey("$link"))
    );
    for (bytes, fault) in [
        (&b"\xa1\x61a\x18\x01"[..], "a long integer"),
        (b"\xa1\x61a\x9f\x01\xff", "an indefinite array"),
        (b"\xa1\x61a\x61\xff", "text that is not UTF-8"),
        (b"\xa2\x61a\x01\x61a\x02", "a repeated key"),
        (b"\xa2\x62aa\x01\x61b\x02", "keys out of order"),
        (b"\xa0\xa0", "a second item"),
        (
            b"\xa1\x61a\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
            "a length without its items",
        ),
    ] {
        assert!(matches!(drisl(bytes), Err(DataError::Cbor(_))), "{fault}");
    }
}

#[test]
fn a_json_number_must_equal_a_64_bit_integer() {
    let number = |text: &str| Ok(json(&format!(r#"{{"a":{text}}}"#))?.get("a").cloned());
    for (text, value) in [
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
        ("-9223372036854775808.0", i64::MIN),
        ("12e2", 1200),
        ("-0.0", 0),
    ] {
        assert_eq!(number(text), Ok(Some(Data::Integer(value))), "{text}");
    }
    for text in ["9223372036854775808", "1e19", "1e999999999999999999999"] {
        assert_eq!(number(text), Err(DataError::IntegerRange), "{text}");
    }
    for text in ["0.5", "1e-1", "1e-999999999999999999999"] {
        assert_eq!(number(text), Err(DataError::Float), "{text}");
    }
}

#[test]
fn json_names_are_unique_and_base64_is_strict() {
    assert!(matches!(
        json(r#"{"a":1,"\u0061":1}"#),
        Err(DataError::Json(_))
    ));
    let bytes = |text: &str| {
        Ok(json(&format!(r#"{{"a":{{"$bytes":"{text}"}}}}"#))?
            .get("a")
            .cloned())
    };
    for text in ["AAE", "AAE="] {
        assert_eq!(bytes(text), Ok(Some(Data::Bytes(vec![0, 1]))), "{text}");
    }
    for text in ["A", "AAE==", "AA=", "=", "AA E", "_-A"] {
        assert_eq!(bytes(text), Err(DataError::InvalidBytes), "{text}");
    }
}

#[test]
fn a_repeated_key_cannot_be_built() {
    let field = || ("a".to_owned(), Data::Null);
    assert_eq!(
        Object::new(vec![field(), field()]),
        Err(DataError::DuplicateKey("a".to_owned()))
    );
}

#[test]
fn both_decoders_keep_the_same_limits() {
    // The innermost value is a link or bytes, which JSON spells as an object.
    let link = r#"{"$link":"bafkreiccldh766hwcnuxnf2wh6jgzepf2nlu2lvcllt63eww5p6chi4ity"}"#;
    for leaf in ["1", r#"{"$bytes":"AAE"}"#, link] {
        let text = |arrays: usize| {
            format!(
                r#"{{"a":{}{leaf}{}}}"#,
                "[".repeat(arrays),
                "]".repeat(arrays)
            )
        };
        let limits = Limits {
            max_depth: 8,
            ..Limits::DEFAULT
        };
        let deepest = Object::from_json(&text(7), limits).expect("eight open containers");
        assert_eq!(
            Object::from_drisl(&deepest.to_drisl(), limits).as_ref(),
            Ok(&deepest)
        );
        for arrays in [8, 9, 60] {
            let refused = Err(DataError::TooDeep { limit: 8 });
            assert_eq!(Object::from_json(&text(arrays), limits), refused);
            let bytes = json(&text(arrays))
                .expect("within the default limits")
                .to_drisl();
            assert_eq!(Object::from_drisl(&bytes, limits), refused);
        }
    }
    let limits = Limits {
        max_bytes: 6,
        ..Limits::DEFAULT
    };
    assert_eq!(
        Object::from_json(r#"{"a":10}"#, limits),
        Err(DataError::TooLong { limit: 6 })
    );
    assert_eq!(
        Object::from_drisl(b"\xa1\x64aaaa\x01", limits),
        Err(DataError::TooLong { limit: 6 })
    );
}

#[test]
fn a_tid_joins_a_time_and_a_clock() {
    let text = "3jzfcijpj2z2a";
    let tid: Tid = text.parse().expect("a TID");
    assert_eq!(
        Tid::new(tid.micros(), tid.clock_id())
            .expect("in range")
            .to_string(),
        text
    );
    assert_eq!(
        Tid::new(0, 0).expect("in range").to_string(),
        "2222222222222"
    );
    // The largest value has 63 one bits.
    let last = Tid::new(Tid::MAX_MICROS, Tid::MAX_CLOCK_ID).expect("in range");
    assert_eq!(last.to_string(), "bzzzzzzzzzzzz");
    assert_eq!(Tid::new(Tid::MAX_MICROS + 1, 0), Err(TidError::Time));
    // The syntax admits the top bit, up to 64 one bits.
    for text in ["c222222222222", "jzzzzzzzzzzzz"] {
        let tid: Tid = text.parse().expect("a TID");
        assert!(tid > last && tid.micros() > Tid::MAX_MICROS);
        assert_eq!(tid.to_string(), text);
        let mut after = TidAllocator::new(0, Some(tid)).expect("a clock identifier");
        assert_eq!(after.allocate(0), Err(TidError::Time));
    }
    assert!("k222222222222".parse::<Tid>().is_err());
    assert_eq!(Tid::new(0, Tid::MAX_CLOCK_ID + 1), Err(TidError::ClockId));
}

#[test]
fn allocated_tids_increase_whatever_the_clock_does() {
    let mut allocator = TidAllocator::new(7, None).expect("a clock identifier");
    let mut allocated: Vec<_> = [1000, 1000, 900, 2000]
        .map(|now| allocator.allocate(now).expect("in range"))
        .into();
    assert_eq!(
        allocated.iter().map(|tid| tid.micros()).collect::<Vec<_>>(),
        [1000, 1001, 1002, 2000]
    );
    // A restart with another clock identifier and a clock that runs behind.
    let mut allocator =
        TidAllocator::new(3, allocated.last().copied()).expect("a clock identifier");
    allocated.push(allocator.allocate(0).expect("in range"));
    assert!(allocated.is_sorted_by(|left, right| left < right));
    let texts: Vec<_> = allocated
        .iter()
        .map(|tid| RecordKey::from(*tid).to_string())
        .collect();
    assert!(texts.is_sorted_by(|left, right| left < right));

    assert_eq!(allocator.allocate(Tid::MAX_MICROS + 1), Err(TidError::Time));
    assert_eq!(allocator.allocate(0).expect("in range").micros(), 2002);
    let last = Tid::new(Tid::MAX_MICROS, 0).expect("in range");
    let mut exhausted = TidAllocator::new(0, Some(last)).expect("a clock identifier");
    assert_eq!(exhausted.allocate(0), Err(TidError::Time));
}

#[test]
fn identifiers_expose_their_parts() {
    let did = Did::new("did:web:localhost%3A1234").expect("a DID");
    assert_eq!(
        (did.method(), did.identifier()),
        ("web", "localhost%3A1234")
    );
    let nsid = Nsid::new("COM.Example.Dept.fooBar").expect("an NSID");
    assert_eq!(
        (nsid.authority().as_str(), nsid.name()),
        ("dept.example.com", "fooBar")
    );

    let text = "at://Ana.Example.com/COM.Example.fooBar/Self";
    let uri: AtUri = text.parse().expect("an AT URI");
    assert_eq!(uri.authority().to_string(), "Ana.Example.com");
    assert_eq!(
        uri.collection().map(Nsid::as_str),
        Some("COM.Example.fooBar")
    );
    assert_eq!(uri.record_key().map(RecordKey::as_str), Some("Self"));
    assert_eq!(uri.to_string(), text);
    assert_eq!(
        uri.normalized().to_string(),
        "at://ana.example.com/com.example.fooBar/Self"
    );
}
