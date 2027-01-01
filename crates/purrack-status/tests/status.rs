// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What a verifier refuses to take for a status.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

use std::cell::Cell;

use purrack_exchange::UnixTime;
use purrack_status::{
    Freshness, Reference, Status, StatusError, StatusList, StatusListToken, Trust,
};
use purrdf_lex::json::{self, Object};
use thin_rust_base64::{encode_url_to_slice, encoded_url_len};
use thin_rust_deflate::{Level, zlib};

const NOW: u64 = 1_790_000_000;
const HEADER: &str = r#"{"alg":"ES256","typ":"statuslist+jwt"}"#;
const URI: &str = "https://status.test/1";
const ISSUER: &str = "https://issuer.test";
/// The two bytes `b9 a3` of section 4.2, one bit for each status.
const LIST: &str = r#"{"bits":1,"lst":"eNrbuRgAAhcBXQ"}"#;

fn encode(bytes: &[u8]) -> String {
    let mut out = vec![0; encoded_url_len(bytes.len()).unwrap()];
    encode_url_to_slice(bytes, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn pack(bytes: &[u8]) -> String {
    encode(&zlib::compress(bytes, Level::DEFAULT))
}

fn object(text: &str) -> Object {
    json::read(text).unwrap().as_object().unwrap().clone()
}

/// A token whose signature is only a word.
fn signed(header: &str, claims: &str) -> String {
    let [header, claims, signature] =
        [header, claims, "issuer"].map(|part| encode(part.as_bytes()));
    format!("{header}.{claims}.{signature}")
}

const TRUST: Trust<'static> = Trust {
    algorithms: &["ES256", "none"],
    credential_issuer: ISSUER,
    issuer: &|token| token.signature() == b"issuer",
    max_list_bytes: 2,
};

/// A token with these claims beside `sub` and `status_list`.
fn token(more: &str) -> Result<StatusListToken, StatusError> {
    let claims = format!(r#"{{"sub":"{URI}","status_list":{LIST},{more}}}"#);
    StatusListToken::read(&signed(HEADER, &claims), &TRUST)
}

fn reference(uri: &str, index: u64) -> Reference {
    let claims = format!(r#"{{"status":{{"status_list":{{"idx":{index},"uri":"{uri}"}}}}}}"#);
    Reference::of(&object(&claims), ISSUER).unwrap().unwrap()
}

fn at(seconds: u64) -> UnixTime {
    UnixTime::from_micros(seconds * 1_000_000)
}

fn fresh(now: u64) -> Freshness {
    Freshness {
        now: at(now),
        leeway: 0,
        max_age: 1000,
        newest: None,
    }
}

#[test]
fn a_status_of_eight_bits_is_one_byte_and_an_unknown_value_is_not_valid() {
    let list = StatusList::read(8, &pack(&[0, 1, 2, 3, 255]), 5).unwrap();
    let found: Vec<_> = (0..5).map(|index| list.status(index).unwrap()).collect();
    let (known, unknown) = (Status::Other(3), Status::Other(255));
    assert_eq!(
        found,
        [
            Status::Valid,
            Status::Invalid,
            Status::Suspended,
            known,
            unknown
        ]
    );
}

#[test]
fn an_index_past_the_end_has_no_status() {
    let token = token(r#""iat":1790000000"#).unwrap();
    let status = |index| token.status(&reference(URI, index), &fresh(NOW));
    assert_eq!(status(15), Ok(Status::Invalid));
    for index in [16, u64::MAX] {
        assert_eq!(status(index), Err(StatusError::NoSuchIndex), "{index}");
    }
}

#[test]
fn a_damaged_list_is_refused() {
    let whole = zlib::compress(&[1, 2, 3], Level::DEFAULT);
    let (mut longer, mut changed) = (whole.clone(), whole.clone());
    longer.push(0);
    *changed.last_mut().unwrap() ^= 1;
    for damaged in [&longer, &changed, &whole[..whole.len() - 1], &[][..]] {
        let read = StatusList::read(1, &encode(damaged), 3);
        assert_eq!(read, Err(StatusError::List), "{damaged:?}");
    }
    assert_eq!(
        StatusList::read(1, "eNrbuRgAAhcBXQ==", 2),
        Err(StatusError::List)
    );
    assert_eq!(
        StatusList::read(1, &encode(&whole), 2),
        Err(StatusError::TooLong)
    );
    for bits in [0, 3, 16] {
        assert_eq!(
            StatusList::read(bits, &encode(&whole), 3),
            Err(StatusError::Bits),
            "{bits}"
        );
    }
}

/// The list here cannot be read, and the refusal is still about the signature.
#[test]
fn the_signature_is_checked_before_the_list() {
    let asked = Cell::new(0);
    let refuse = |_: &purrack_sdjwt::Jws<'_>| {
        asked.set(asked.get() + 1);
        false
    };
    let trust = Trust {
        issuer: &refuse,
        ..TRUST
    };
    let claims = format!(r#"{{"sub":"{URI}","iat":1,"status_list":{{"bits":1,"lst":"?"}}}}"#);
    let read = StatusListToken::read(&signed(HEADER, &claims), &trust);
    assert_eq!((read, asked.get()), (Err(StatusError::Signature), 1));
}

#[test]
fn a_signed_list_that_grows_too_long_is_refused() {
    let list = pack(&[0; 3]);
    let claims = format!(r#"{{"sub":"{URI}","iat":1,"status_list":{{"bits":1,"lst":"{list}"}}}}"#);
    let read = |max_list_bytes| {
        let trust = Trust {
            max_list_bytes,
            ..TRUST
        };
        StatusListToken::read(&signed(HEADER, &claims), &trust).map(|_| ())
    };
    assert_eq!(read(3), Ok(()));
    assert_eq!(read(2), Err(StatusError::TooLong));
}

/// An issuer that is accepted for its own credentials signs a list for the address of another.
/// The caller keeps lists by address, so it asks that list about the other's credential.
#[test]
fn a_kept_list_gives_no_status_for_the_credential_of_another_issuer() {
    let token = token(r#""iat":1790000000"#).unwrap();
    let claims = object(&format!(
        r#"{{"status":{{"status_list":{{"idx":1,"uri":"{URI}"}}}}}}"#
    ));
    let status = |issuer| {
        let reference = Reference::of(&claims, issuer).unwrap().unwrap();
        token.status(&reference, &fresh(NOW))
    };
    assert_eq!(status(ISSUER), Ok(Status::Valid));
    assert_eq!(status("https://other.test"), Err(StatusError::Issuer));
}

#[test]
fn a_token_with_another_header_is_refused() {
    let claims = format!(r#"{{"sub":"{URI}","iat":1,"status_list":{LIST}}}"#);
    for (header, error) in [
        (r#"{"alg":"ES256","typ":"JWT"}"#, StatusError::Type),
        (r#"{"alg":"ES256"}"#, StatusError::Type),
        (
            r#"{"alg":"none","typ":"statuslist+jwt"}"#,
            StatusError::Algorithm,
        ),
        (
            r#"{"alg":"HS256","typ":"statuslist+jwt"}"#,
            StatusError::Algorithm,
        ),
        (
            r#"{"alg":"ES256","typ":"statuslist+jwt","crit":["x"]}"#,
            StatusError::Critical,
        ),
    ] {
        let read = StatusListToken::read(&signed(header, &claims), &TRUST);
        assert_eq!(read, Err(error), "{header}");
    }
    assert_eq!(StatusListToken::read("a.b", &TRUST), Err(StatusError::Form));
}

#[test]
fn a_token_with_a_wrong_claim_is_refused() {
    let claim = |name| StatusError::Claim { name };
    for (claims, error) in [
        (format!(r#"{{"iat":1,"status_list":{LIST}}}"#), claim("sub")),
        (
            format!(r#"{{"sub":"a:b","status_list":{LIST}}}"#),
            claim("iat"),
        ),
        (
            format!(r#"{{"sub":"a:b","iat":1.5,"status_list":{LIST}}}"#),
            claim("iat"),
        ),
        (
            format!(r#"{{"sub":"a:b","iat":1,"exp":"2","status_list":{LIST}}}"#),
            claim("exp"),
        ),
        (
            format!(r#"{{"sub":"a:b","iat":1,"ttl":0,"status_list":{LIST}}}"#),
            claim("ttl"),
        ),
        (
            format!(r#"{{"sub":"a:b","iat":1,"aud":"x","status_list":{LIST}}}"#),
            StatusError::Audience,
        ),
        (r#"{"sub":"a:b","iat":1}"#.into(), claim("status_list")),
        (
            r#"{"sub":"a:b","iat":1,"status_list":{"bits":1}}"#.into(),
            claim("status_list"),
        ),
        (
            r#"{"sub":"a:b","iat":1,"status_list":{"lst":""}}"#.into(),
            claim("status_list"),
        ),
        // 257 is 1 in its last eight bits.
        (
            r#"{"sub":"a:b","iat":1,"status_list":{"bits":257,"lst":""}}"#.into(),
            StatusError::Bits,
        ),
    ] {
        let read = StatusListToken::read(&signed(HEADER, &claims), &TRUST);
        assert_eq!(read, Err(error), "{claims}");
    }
}

/// Each time at the last second that is accepted and the first that is not.
#[test]
fn a_list_is_used_only_in_its_time() {
    let token = token(r#""iat":1790000000,"nbf":1790000010,"exp":1790000100"#).unwrap();
    let reference = reference(URI, 1);
    let status = |freshness: Freshness| token.status(&reference, &freshness);
    let ok = Ok(Status::Valid);
    assert_eq!(status(fresh(NOW + 9)), Err(StatusError::NotYetValid));
    assert_eq!(status(fresh(NOW + 10)), ok);
    assert_eq!(status(fresh(NOW + 99)), ok);
    // The same token, kept by the caller, is refused once its time is over.
    assert_eq!(status(fresh(NOW + 100)), Err(StatusError::Expired));
    let leeway = |now| Freshness {
        leeway: 5,
        ..fresh(now)
    };
    assert_eq!(status(leeway(NOW + 4)), Err(StatusError::NotYetValid));
    assert_eq!(status(leeway(NOW + 5)), ok);
    assert_eq!(status(leeway(NOW + 104)), ok);
    assert_eq!(status(leeway(NOW + 105)), Err(StatusError::Expired));
}

#[test]
fn a_list_from_the_future_or_older_than_the_caller_accepts_is_refused() {
    let token = token(r#""iat":1790000000"#).unwrap();
    let status = |now| token.status(&reference(URI, 1), &fresh(now));
    assert_eq!(status(NOW - 1), Err(StatusError::NotYetValid));
    assert_eq!(status(NOW + 1000), Ok(Status::Valid));
    assert_eq!(status(NOW + 1001), Err(StatusError::Stale));
    let leeway = |now| {
        let freshness = Freshness {
            leeway: 5,
            ..fresh(now)
        };
        token.status(&reference(URI, 1), &freshness)
    };
    assert_eq!(leeway(NOW + 1005), Ok(Status::Valid));
    assert_eq!(leeway(NOW + 1006), Err(StatusError::Stale));
}

/// The old list still holds and is in its time. Only what the caller has seen shows that it
/// lacks the revocation.
#[test]
fn an_older_list_cannot_take_a_revocation_back() {
    let old = token(r#""iat":1789999990,"exp":1790000100"#).unwrap();
    let new = token(r#""iat":1790000000,"exp":1790000100"#).unwrap();
    let reference = reference(URI, 1);
    let seen = |newest| Freshness {
        newest: Some(newest),
        ..fresh(NOW)
    };
    let newest = new.head();
    assert_eq!(old.status(&reference, &seen(old.head())), Ok(Status::Valid));
    assert_eq!(new.status(&reference, &seen(newest)), Ok(Status::Valid));
    assert_eq!(
        old.status(&reference, &seen(newest)),
        Err(StatusError::Superseded)
    );
}

#[test]
fn another_list_of_the_same_second_cannot_take_a_revocation_back() {
    let reference = reference(URI, 1);
    let read = |bits: u8, list: &[u8], more: &str| {
        let claims = format!(
            r#"{{"sub":"{URI}","status_list":{{"bits":{bits},"lst":"{}"}},"iat":1790000000{more}}}"#,
            pack(list)
        );
        StatusListToken::read(&signed(HEADER, &claims), &TRUST).unwrap()
    };
    let revoked = read(1, &[0b10, 0], "");
    let seen = Freshness {
        newest: Some(revoked.head()),
        ..fresh(NOW)
    };
    // The same list again, also with another end.
    let again = read(1, &[0b10, 0], r#","exp":1790000100"#);
    assert_eq!(again.head(), revoked.head());
    assert_eq!(again.status(&reference, &seen), Ok(Status::Invalid));
    // Other bytes, and the same bytes as statuses of two bits, where the index is not revoked.
    for other in [read(1, &[0, 0], ""), read(2, &[0b10, 0], "")] {
        assert_eq!(
            other.status(&reference, &seen),
            Err(StatusError::Inconsistent)
        );
    }
}

#[test]
fn a_list_speaks_only_for_its_own_address() {
    let token = token(r#""iat":1790000000"#).unwrap();
    for uri in [
        "https://status.test/2",
        "https://status.test/1/",
        "HTTPS://status.test/1",
    ] {
        let status = token.status(&reference(uri, 1), &fresh(NOW));
        assert_eq!(status, Err(StatusError::Subject), "{uri}");
    }
}

#[test]
fn a_credential_without_a_status_is_told_from_one_with_a_wrong_status() {
    assert_eq!(Reference::of(&object("{}"), ISSUER), Ok(None));
    let other = object(r#"{"status":{"identifier_list":{}}}"#);
    assert_eq!(
        Reference::of(&other, ISSUER),
        Err(StatusError::OtherMechanism)
    );
    for status in [
        "null",
        "{}",
        r#"{"status_list":null}"#,
        r#"{"status_list":{"idx":0}}"#,
        r#"{"status_list":{"uri":"https://status.test/1"}}"#,
        r#"{"status_list":{"idx":-1,"uri":"https://status.test/1"}}"#,
        r#"{"status_list":{"idx":"0","uri":"https://status.test/1"}}"#,
        r#"{"status_list":{"idx":0,"uri":"/1"}}"#,
        r#"{"status_list":{"idx":0,"uri":""}}"#,
    ] {
        let claims = object(&format!(r#"{{"status":{status}}}"#));
        assert_eq!(
            Reference::of(&claims, ISSUER),
            Err(StatusError::Reference),
            "{status}"
        );
    }
}

#[test]
fn a_kept_list_is_due_after_its_ttl_or_at_its_end() {
    let due = |more: &str, now| token(more).unwrap().is_due(at(NOW + 50), at(now));
    let ttl = r#""iat":1790000000,"exp":1790000072,"ttl":20"#;
    assert!(!due(ttl, NOW + 70));
    assert!(due(ttl, NOW + 71));
    let ends_first = r#""iat":1790000000,"exp":1790000060,"ttl":20"#;
    assert!(!due(ends_first, NOW + 59));
    assert!(due(ends_first, NOW + 60));
    let end = r#""iat":1790000000,"exp":1790000100"#;
    assert!(!due(end, NOW + 99));
    assert!(due(end, NOW + 100));
    assert!(due(r#""iat":1790000000"#, NOW + 50));
}
