// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A synthetic person from a provider to a verifier, and what neither side accepts. The
//! signatures are only words.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failed step fails its test"
)]

use purrack_attestation::{
    Attestation, AttestationError, Kind, PID_TYPE, Picture, PictureRule, PidText, Sex, check_issued,
};
use purrack_exchange::{Entropy, Unavailable, UnixTime};
use purrack_sdjwt::{
    Credential, Issuance, Jws, KeyBinding, Policy, SdJwt, SdJwtError, SignError, SigningKey,
    TypeError, Verified,
};
use purrdf_lex::json::{self, Object, Value};

struct Key(&'static [u8]);

impl SigningKey for Key {
    fn algorithm(&self) -> &'static str {
        "ES256"
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(self.0.to_vec())
    }
}

/// One salt for all. Each claim here has another name or value, so no digest repeats.
struct Host;

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        out.fill(7);
        Ok(())
    }
}

const POLICY: Policy<'static> = Policy {
    algorithms: &["ES256"],
    types: &["dc+sd-jwt"],
    required: &["iss", "vct"],
    now: UnixTime::from_micros(1_790_000_000_000_000),
    leeway: 0,
    issuer: &|signed: &Jws<'_>| signed.signature() == b"provider",
};

const PERSON: &str = r#"{
    "iss": "https://provider.test", "vct": "urn:eudi:pid:1", "exp": 1790600000,
    "family_name": "Šimić", "given_name": "Zoë 春",
    "birthdate": "1980-02-29", "place_of_birth": {"country": "DD", "locality": "Jena"},
    "nationalities": ["FR", "QU"], "picture": "data:image/jpeg;base64,/9j/4A==",
    "address": {"country": "IT", "house_number": "1a"},
    "sex": 5, "email": "zoe@person.test", "phone_number": "+31123456789",
    "issuing_authority": "DE", "issuing_country": "DE", "issuing_jurisdiction": "DE-BY",
    "date_of_issuance": "2026-01-02", "date_of_expiry": "2036-01-02",
    "trust_anchor": "https://provider.test/anchors", "attestation_legal_category": "PID"
}"#;

fn object(text: &str) -> Object {
    let Value::Object(ref object) = json::read(text).unwrap() else {
        panic!("not an object");
    };
    object.clone()
}

/// `PERSON` with `name` set to this JSON value, or without it.
fn person(name: &str, value: Option<&str>) -> Object {
    let mut claims = Object::new();
    for (key, old) in object(PERSON).iter() {
        if key != name {
            claims.push(key.to_owned(), old.clone());
        }
    }
    if let Some(value) = value {
        claims.push(name.to_owned(), json::read(value).unwrap());
    }
    claims
}

fn issue(claims: Object, hideable: &[&str], key: &'static [u8]) -> SdJwt {
    let issuance = Issuance {
        kind: "dc+sd-jwt",
        header: Object::new(),
        claims,
        hideable,
    };
    issuance.sign(&Key(key), &Host).unwrap()
}

fn show(held: &Credential, shown: &[&str]) -> Verified {
    let sent = held.present(shown).unwrap();
    verify(sent.as_str()).unwrap()
}

fn verify(text: &str) -> Result<Verified, SdJwtError> {
    SdJwt::parse(text)?.verify(&POLICY, "https://shop.test", KeyBinding::NotRequired)
}

#[test]
fn a_verifier_reads_the_person_that_a_provider_signed() {
    let claims = object(PERSON);
    assert_eq!(claims.get("vct").and_then(Value::as_str), Some(PID_TYPE));
    check_issued(&claims, PictureRule::Required).unwrap();
    let hideable = [
        "/family_name",
        "/given_name",
        "/birthdate",
        "/place_of_birth",
        "/place_of_birth/country",
        "/nationalities/0",
        "/picture",
        "/sex",
        "/address/house_number",
    ];
    let held = issue(claims, &hideable, b"provider")
        .accept(&POLICY)
        .unwrap();
    let all = show(&held, &hideable);
    let all = Attestation::new(Kind::Pid, all).unwrap();
    let pid = all.pid().unwrap();
    for (claim, expected) in [
        (PidText::FamilyName, "Šimić"),
        (PidText::GivenName, "Zoë 春"),
        (PidText::Birthdate, "1980-02-29"),
        (PidText::BirthCountry, "DD"),
        (PidText::BirthLocality, "Jena"),
        (PidText::AddressCountry, "IT"),
        (PidText::AddressHouseNumber, "1a"),
        (PidText::IssuingJurisdiction, "DE-BY"),
    ] {
        assert_eq!(pid.text(claim), Some(expected), "{claim:?}");
    }
    assert_eq!(pid.text(PidText::BirthRegion), None);
    assert_eq!(pid.nationalities().collect::<Vec<_>>(), ["FR", "QU"]);
    assert_eq!(pid.sex(), Some(Sex::Diverse));
    let picture = Picture::Jpeg(vec![0xff, 0xd8, 0xff, 0xe0]);
    assert_eq!(pid.picture(), Some(picture));

    // A person can refuse mandatory claims.
    let few = Attestation::new(Kind::Pid, show(&held, &["/given_name"])).unwrap();
    let pid = few.pid().unwrap();
    assert_eq!(pid.text(PidText::GivenName), Some("Zoë 春"));
    assert_eq!(pid.text(PidText::FamilyName), None);
    assert_eq!(pid.nationalities().collect::<Vec<_>>(), ["QU"]);
    assert_eq!((pid.sex(), pid.picture()), (None, None));
    assert!(!format!("{few:?} {pid:?}").contains("Zoë"));
}

#[test]
fn a_provider_signs_only_complete_data() {
    let check = |name, value| check_issued(&person(name, value), PictureRule::Optional);
    for name in [
        "family_name",
        "given_name",
        "birthdate",
        "place_of_birth",
        "nationalities",
        "issuing_authority",
        "issuing_country",
        "exp",
    ] {
        assert_eq!(check(name, None), Err(AttestationError::Missing(name)));
    }
    for (name, empty) in [("place_of_birth", "{}"), ("nationalities", "[]")] {
        let missing = Err(AttestationError::Missing(name));
        assert_eq!(check(name, Some(empty)), missing);
    }
    assert_eq!(check("picture", None), Ok(()));
    assert_eq!(
        check_issued(&person("picture", None), PictureRule::Required),
        Err(AttestationError::Missing("picture"))
    );
    let opted_out = person("picture", Some(r#""""#));
    assert_eq!(check_issued(&opted_out, PictureRule::Required), Ok(()));
    // A domestic type can add claims, and need not add an age.
    assert_eq!(check("vct", Some(r#""urn:eudi:pid:de:1""#)), Ok(()));
    assert_eq!(check("tax_class", Some("4")), Ok(()));
}

#[test]
fn a_claim_in_another_form_is_refused_on_both_sides() {
    for (name, value, path) in [
        ("family_name", "null", "family_name"),
        ("birthdate", r#""1979-02-29""#, "birthdate"),
        ("birthdate", r#""29-02-1980""#, "birthdate"),
        ("birthdate", r#""1980-02-29T00:00:00Z""#, "birthdate"),
        ("date_of_expiry", r#""2036""#, "date_of_expiry"),
        ("place_of_birth", r#""Jena""#, "place_of_birth"),
        (
            "place_of_birth",
            r#"{"country":"de"}"#,
            "place_of_birth.country",
        ),
        (
            "place_of_birth",
            r#"{"locality":1}"#,
            "place_of_birth.locality",
        ),
        ("address", r#"{"country":"ITA"}"#, "address.country"),
        ("address", "[]", "address"),
        ("nationalities", r#""FR""#, "nationalities"),
        ("nationalities", r#"["FR","fr"]"#, "nationalities"),
        ("sex", "7", "sex"),
        ("sex", r#""5""#, "sex"),
        ("picture", r#""data:image/png;base64,iVBORw==""#, "picture"),
        ("picture", r#""data:image/jpeg;base64,iVBORw==""#, "picture"),
        ("picture", r#""data:image/jpeg;base64,/9j/4A""#, "picture"),
        ("phone_number", r#""0031123456""#, "phone_number"),
        ("phone_number", r#""+31 123""#, "phone_number"),
        ("phone_number", r#""+""#, "phone_number"),
        ("email", r#""zoe""#, "email"),
        ("email", r#""@person.test""#, "email"),
        ("issuing_jurisdiction", r#""FR-75""#, "issuing_jurisdiction"),
        ("issuing_jurisdiction", r#""DE-""#, "issuing_jurisdiction"),
        (
            "issuing_jurisdiction",
            r#""DE-BYXX""#,
            "issuing_jurisdiction",
        ),
        ("trust_anchor", r#""anchors""#, "trust_anchor"),
    ] {
        let claims = person(name, Some(value));
        let error = AttestationError::Form(path);
        assert_eq!(
            check_issued(&claims, PictureRule::Optional),
            Err(error),
            "{value}"
        );
        let held = issue(claims, &[], b"provider").accept(&POLICY).unwrap();
        let refused = Attestation::new(Kind::Pid, show(&held, &[]));
        assert_eq!(refused.unwrap_err(), error, "{value}");
    }
}

/// Take a credential with these claims as an attestation of `kind`.
fn take(kind: Kind, claims: Object) -> Result<Kind, AttestationError> {
    let seen = verify(&issue(claims, &[], b"provider").to_text());
    seen.map_or_else(
        |error| panic!("{error}"),
        |seen| {
            let taken = Attestation::new(kind, seen)?;
            assert_eq!(taken.pid().is_some(), kind == Kind::Pid);
            Ok(taken.kind())
        },
    )
}

#[test]
fn an_attestation_keeps_to_its_kind() {
    let others = [Kind::Qualified, Kind::PublicSector, Kind::NonQualified];
    let age = r#"{"iss":"https://ages.test","vct":"urn:test:age:1","age_over_18":true}"#;
    let known = r#"{"iss":"https://ages.test","vct":"urn:test:age:1",
        "aka_vcts":["urn:eudi:pid:1"],"age_over_18":true}"#;
    let labelled = r#"{"iss":"https://ages.test","vct":"urn:test:age:1",
        "attestation_legal_category":"PID"}"#;
    for kind in others {
        assert_eq!(take(kind, object(age)), Ok(kind));
        for claims in [PERSON, known, labelled] {
            assert_eq!(
                take(kind, object(claims)),
                Err(AttestationError::Kind),
                "{claims}"
            );
        }
    }
    for claims in [
        object(age),
        object(known),
        person("vct", Some(r#""urn:eudi:pid:""#)),
        person("attestation_legal_category", Some(r#""QEAA""#)),
        person("attestation_legal_category", Some("1")),
    ] {
        assert_eq!(take(Kind::Pid, claims), Err(AttestationError::Kind));
    }
    let untyped = person("vct", Some("1"));
    let no_type = Err(AttestationError::Type(TypeError::NoType));
    assert_eq!(take(Kind::Pid, untyped), no_type);
}

#[test]
fn an_age_that_the_wallet_computes_is_no_claim_of_the_provider() {
    let signed = issue(object(PERSON), &["/birthdate"], b"provider").to_text();
    // `["salt","age_over_18",true]`
    let added = signed + "WyJzYWx0IiwiYWdlX292ZXJfMTgiLHRydWVd~";
    assert_eq!(verify(&added).unwrap_err(), SdJwtError::UnknownDisclosure);
    let own = issue(person("age_over_18", Some("true")), &[], b"wallet");
    assert_eq!(
        verify(&own.to_text()).unwrap_err(),
        SdJwtError::IssuerSignature
    );
}
