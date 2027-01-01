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
    Attestation, AttestationError, Kind, PID_TYPE, Picture, PidText, Sex, check_credential,
    check_issuance, check_picture, check_published_text,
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
    "iss": "https://provider.test", "vct": "urn:eudi:pid:1", "vct#integrity": "sha256-AA==",
    "nbf": 1789990000, "exp": 1790076400, "cnf": {"jwk": {"kty": "EC"}},
    "family_name": "Šimić", "given_name": "Zoë 春",
    "birthdate": "1980-02-29", "place_of_birth": {"country": "DD", "locality": "Jena"},
    "nationalities": ["FR", "QU"], "picture": "data:image/jpeg;base64,/9j/4A==",
    "address": {"country": "IT", "house_number": "1a"},
    "sex": 5, "email": "zoe@person.test", "phone_number": "+31123456789",
    "issuing_authority": "DE", "issuing_country": "DE", "issuing_jurisdiction": "DE-BY",
    "date_of_issuance": "2026-01-02", "date_of_expiry": "2036-01-02", "document_number": "D1",
    "trust_anchor": "https://provider.test/anchors", "attestation_legal_category": "PID"
}"#;

/// What the law lets a person hide in `PERSON`.
const HIDEABLE: [&str; 18] = [
    "/family_name",
    "/given_name",
    "/birthdate",
    "/place_of_birth",
    "/nationalities",
    "/picture",
    "/address/country",
    "/address/house_number",
    "/sex",
    "/email",
    "/phone_number",
    "/issuing_authority",
    "/issuing_country",
    "/issuing_jurisdiction",
    "/date_of_issuance",
    "/date_of_expiry",
    "/document_number",
    "/nationalities/0",
];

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

/// An attestation that names the certificate of its issuer. The holder can hide what
/// `HIDEABLE` lists and `claims` has.
fn issuance(claims: Object) -> Issuance<'static> {
    let whole = Value::Object(claims.clone());
    let hideable: Vec<_> = HIDEABLE
        .into_iter()
        .filter(|pointer| whole.pointer(pointer).is_some())
        .collect();
    Issuance {
        kind: "dc+sd-jwt",
        header: Object::new()
            .with("x5u", "https://provider.test/certificate")
            .with("x5t#S256", "AA"),
        claims,
        hideable: hideable.leak(),
    }
}

fn issue(claims: Object, key: &'static [u8]) -> SdJwt {
    issuance(claims).sign(&Key(key), &Host).unwrap()
}

/// All of this credential, as a verifier sees it.
fn seen(claims: Object) -> Verified {
    verify(&issue(claims, b"provider").to_text()).unwrap()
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
    check_picture(&claims).unwrap();
    check_issuance(Kind::Pid, &issuance(claims.clone())).unwrap();
    let held = issue(claims, b"provider").accept(&POLICY).unwrap();
    check_credential(Kind::Pid, &held).unwrap();
    let all = show(&held, &HIDEABLE);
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
    let few =
        Attestation::new(Kind::Pid, show(&held, &["/given_name", "/address/country"])).unwrap();
    let pid = few.pid().unwrap();
    assert_eq!(pid.text(PidText::GivenName), Some("Zoë 春"));
    assert_eq!(pid.text(PidText::FamilyName), None);
    assert_eq!(pid.text(PidText::AddressCountry), Some("IT"));
    assert_eq!(pid.text(PidText::AddressHouseNumber), None);
    assert_eq!(pid.nationalities().count(), 0);
    assert_eq!((pid.sex(), pid.picture()), (None, None));
    assert!(!format!("{few:?} {pid:?}").contains("Zoë"));
}

#[test]
fn a_provider_signs_only_complete_data() {
    let check = |name, value| check_issuance(Kind::Pid, &issuance(person(name, value)));
    for name in [
        "family_name",
        "given_name",
        "birthdate",
        "place_of_birth",
        "nationalities",
        "issuing_authority",
        "issuing_country",
        "nbf",
        "exp",
        "cnf",
    ] {
        assert_eq!(check(name, None), Err(AttestationError::Missing(name)));
    }
    for (name, empty) in [("place_of_birth", "{}"), ("nationalities", "[]")] {
        let missing = Err(AttestationError::Missing(name));
        assert_eq!(check(name, Some(empty)), missing);
    }
    assert_eq!(check("picture", None), Ok(()));
    let missing = Err(AttestationError::Missing("picture"));
    assert_eq!(check_picture(&person("picture", None)), missing);
    let opted_out = person("picture", Some(r#""""#));
    assert_eq!(check_picture(&opted_out), Ok(()));
    let unrelated = Err(AttestationError::Missing("aka_vcts"));
    let foreign = domestic(object(PERSON), r#"["urn:eudi:pid:de:0"]"#);
    assert_eq!(check_issuance(Kind::Pid, &issuance(foreign)), unrelated);
    assert_eq!(check("vct", Some(r#""urn:eudi:pid:de:1""#)), unrelated);

    // The holder must be able to hide each claim by itself.
    for (name, path) in [
        ("/family_name", "family_name"),
        ("/place_of_birth", "place_of_birth"),
        ("/nationalities", "nationalities"),
        ("/picture", "picture"),
        ("/address/country", "address.country"),
        ("/issuing_country", "issuing_country"),
    ] {
        let mut one = issuance(object(PERSON));
        let others = HIDEABLE.into_iter().filter(|pointer| *pointer != name);
        one.hideable = others.collect::<Vec<_>>().leak();
        let error = Err(AttestationError::NotHideable(path));
        assert_eq!(check_issuance(Kind::Pid, &one), error);
        let held = one.sign(&Key(b"provider"), &Host).unwrap();
        let held = held.accept(&POLICY).unwrap();
        assert_eq!(check_credential(Kind::Pid, &held), error);
    }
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
        ("trust_anchor", r#""javascript:alert""#, "trust_anchor"),
        ("trust_anchor", r#""https:///anchors""#, "trust_anchor"),
        ("cnf", r#"{"kid":"k"}"#, "cnf"),
        // A private key.
        ("cnf", r#"{"jwk":{"kty":"EC","d":"AA"}}"#, "cnf"),
        ("cnf", r#"{"jwk":{"kty":"AKP","priv":"AA"}}"#, "cnf"),
        // A shared secret, and no key.
        ("cnf", r#"{"jwk":{"kty":"oct"}}"#, "cnf"),
        ("cnf", r#"{"jwk":{"kty":"x","k":"AA"}}"#, "cnf"),
        (
            "cnf",
            r#"{"jwk":{"kty":"RSA","n":"AA","e":"AQAB","p":"AA"}}"#,
            "cnf",
        ),
        ("cnf", r#"{"jwk":{}}"#, "cnf"),
        ("status", "1", "status"),
        ("iat", r#""now""#, "iat"),
        ("sub", "1", "sub"),
        ("jti", "1", "jti"),
        ("vct#integrity", "1", "vct#integrity"),
        ("oneTime", "true", "oneTime"),
        ("shortLived", "true", "shortLived"),
    ] {
        let claims = person(name, Some(value));
        let error = AttestationError::Form(path);
        let refused = check_issuance(Kind::Pid, &issuance(claims.clone()));
        assert_eq!(refused, Err(error), "{value}");
        let refused = Attestation::new(Kind::Pid, seen(claims));
        assert_eq!(refused.unwrap_err(), error, "{value}");
    }
    let late = issuance(person("exp", Some(r#""soon""#)));
    let error = Err(AttestationError::Form("exp"));
    assert_eq!(check_issuance(Kind::Pid, &late), error);
}

/// Take a credential with these claims as an attestation of `kind`.
fn take(kind: Kind, claims: Object) -> Result<Kind, AttestationError> {
    let taken = Attestation::new(kind, seen(claims))?;
    assert_eq!(taken.pid().is_some(), kind == Kind::Pid);
    Ok(taken.kind())
}

/// `claims` with a domestic type that states these other types.
fn domestic(mut claims: Object, types: &str) -> Object {
    claims.remove("vct");
    claims.push("vct".to_owned(), Value::from("urn:eudi:pid:de:1"));
    claims.push("aka_vcts".to_owned(), json::read(types).unwrap());
    claims
}

/// An attestation of an age, with these claims too.
fn age(more: &str) -> Object {
    object(&format!(
        r#"{{"iss":"https://ages.test","vct":"urn:test:age:1","vct#integrity":"sha256-AA==",
            "nbf":1789990000,"exp":1790076400,"age_over_18":true{more}}}"#
    ))
}

#[test]
fn an_attestation_keeps_to_its_kind() {
    let qualified = r#","shortLived":null,"category":"urn:etsi:esi:eaa:eu:qualified""#;
    let public = r#","shortLived":null,"category":"urn:etsi:esi:eaa:eu:pub""#;
    for (kind, own, others) in [
        (Kind::Qualified, qualified, [public, r#","category":"x""#]),
        (Kind::PublicSector, public, [qualified, r#","category":1"#]),
        (Kind::NonQualified, "", [qualified, public]),
    ] {
        assert_eq!(take(kind, age(own)), Ok(kind));
        let mut foreign = vec![
            object(PERSON),
            age(&format!(r#"{own},"aka_vcts":["urn:eudi:pid:1"]"#)),
            age(&format!(r#"{own},"attestation_legal_category":"PID""#)),
        ];
        foreign.extend(others.map(age));
        for claims in foreign {
            assert_eq!(take(kind, claims), Err(AttestationError::Kind), "{kind:?}");
        }
    }
    for claims in [
        age(""),
        age(r#","aka_vcts":["urn:eudi:pid:1"]"#),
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
    let signed = issue(object(PERSON), b"provider").to_text();
    // `["salt","age_over_18",true]`
    let added = signed + "WyJzYWx0IiwiYWdlX292ZXJfMTgiLHRydWVd~";
    assert_eq!(verify(&added).unwrap_err(), SdJwtError::UnknownDisclosure);
    let own = issue(person("age_over_18", Some("true")), b"wallet");
    assert_eq!(
        verify(&own.to_text()).unwrap_err(),
        SdJwtError::IssuerSignature
    );
}

#[test]
fn an_attestation_without_a_status_list_lasts_a_day_at_most() {
    let until = |mut claims: Object, end: u64| {
        claims.remove("exp");
        claims.push("exp".to_owned(), Value::from(end));
        claims
    };
    let day = 1_790_076_400;
    let qualified = r#","sub":"s","shortLived":null,"category":"urn:etsi:esi:eaa:eu:qualified""#;
    let public = r#","sub":"s","shortLived":null,"category":"urn:etsi:esi:eaa:eu:pub",
        "issuing_authority":"DE","issuing_country":"DE""#;
    let refused = Err(AttestationError::Missing("status.status_list"));
    for (kind, claims) in [
        (Kind::Pid, object(PERSON)),
        (Kind::Qualified, age(qualified)),
        (Kind::PublicSector, age(public)),
    ] {
        let check = |claims| check_issuance(kind, &issuance(claims));
        assert_eq!(check(until(claims.clone(), day)), Ok(()), "{kind:?}");
        assert_eq!(check(until(claims, day + 1)), refused, "{kind:?}");
    }
    // A wallet refuses it too. The rule binds the issuer, so a verifier takes it.
    let long = until(object(PERSON), day + 1);
    let held = issue(long.clone(), b"provider").accept(&POLICY).unwrap();
    assert_eq!(check_credential(Kind::Pid, &held), refused);
    assert_eq!(take(Kind::Pid, long), Ok(Kind::Pid));
    // A list can revoke it, and a rulebook rules the others.
    let mut claims = object(PERSON);
    claims.push(
        "status".to_owned(),
        json::read(r#"{"status_list":{"idx":0,"uri":"https://provider.test/1"}}"#).unwrap(),
    );
    assert_eq!(
        check_issuance(Kind::Pid, &issuance(until(claims, day + 1))),
        Ok(())
    );
    // Another mechanism is no status list.
    let mut claims = object(PERSON);
    claims.push("status".to_owned(), json::read(r#"{"other":{}}"#).unwrap());
    assert_eq!(
        check_issuance(Kind::Pid, &issuance(until(claims, day + 1))),
        refused
    );
    let other = until(age(""), day + 1);
    assert_eq!(check_issuance(Kind::NonQualified, &issuance(other)), Ok(()));
}

#[test]
fn an_issuer_states_what_its_kind_needs() {
    let qualified = r#","sub":"s","category":"urn:etsi:esi:eaa:eu:qualified""#;
    let check = |kind, more: &str| check_issuance(kind, &issuance(age(more)));
    let with = |more: &str| check(Kind::Qualified, &format!("{qualified}{more}"));
    let missing = |name| Err(AttestationError::Missing(name));
    let status = r#","status":{"status_list":{"idx":0,"uri":"https://ages.test/1"}}"#;
    assert_eq!(with(status), Ok(()));
    assert_eq!(with(r#","shortLived":null,"oneTime":null"#), Ok(()));
    assert_eq!(with(""), missing("status"));
    let unknown = take(Kind::Qualified, age(qualified));
    assert_eq!(unknown.unwrap_err(), AttestationError::Missing("status"));
    assert_eq!(
        with(&format!(r#"{status},"shortLived":null"#)),
        Err(AttestationError::NotAllowed("status"))
    );
    assert_eq!(check(Kind::PublicSector, status), missing("category"));
    assert_eq!(check(Kind::NonQualified, ""), Ok(()));
    let mut other_format = issuance(age(""));
    other_format.kind = "JWT";
    let error = Err(AttestationError::Form("typ"));
    assert_eq!(check_issuance(Kind::NonQualified, &other_format), error);
    let aimed = check(Kind::NonQualified, r#","aud":"https://shop.test""#);
    assert_eq!(aimed, Err(AttestationError::NotAllowed("aud")));

    let bound = check(Kind::NonQualified, r#","cnf":{"kid":"k"}"#);
    assert_eq!(bound, Err(AttestationError::Form("cnf")));

    // The header names the certificate of a qualified or a public issuer.
    for name in ["x5u", "x5t#S256"] {
        for (kind, claims, expected) in [
            (Kind::Pid, object(PERSON), Ok(())),
            (
                Kind::Qualified,
                age(&format!("{qualified}{status}")),
                missing(name),
            ),
            (Kind::NonQualified, age(""), Ok(())),
        ] {
            let mut one = issuance(claims);
            one.header.remove(name);
            assert_eq!(check_issuance(kind, &one), expected);
            let sent = one.sign(&Key(b"provider"), &Host).unwrap().to_text();
            let taken = Attestation::new(kind, verify(&sent).unwrap());
            assert_eq!(taken.map(|_| ()), expected);
        }
    }
}

/// The published text and the errata of the Commission differ here.
#[test]
fn a_disputed_rule_refuses_nothing_unless_the_caller_asks_for_it() {
    let missing = |name| Err(AttestationError::Missing(name));
    let text = |kind, one: &Issuance<'_>| check_published_text(kind, &one.header, &one.claims);
    let whole = issuance(lawful());
    assert_eq!(text(Kind::Pid, &whole), Ok(()));

    let mut plain = lawful();
    plain.remove("vct#integrity");
    assert_eq!(take(Kind::Pid, plain.clone()), Ok(Kind::Pid));
    let plain = issuance(plain);
    assert_eq!(check_issuance(Kind::Pid, &plain), Ok(()));
    assert_eq!(text(Kind::Pid, &plain), missing("vct#integrity"));

    for name in ["x5u", "x5t#S256"] {
        let mut one = issuance(lawful());
        one.header.remove(name);
        assert_eq!(check_issuance(Kind::Pid, &one), Ok(()));
        assert_eq!(text(Kind::Pid, &one), missing(name));
        let mut other = issuance(age(""));
        other.header.remove(name);
        assert_eq!(text(Kind::NonQualified, &other), Ok(()));
        one.header.push(name.to_owned(), Value::from(""));
        let error = Err(AttestationError::Form(name));
        assert_eq!(check_issuance(Kind::Pid, &one), error);
    }

    // A provider writes no second period, and a verifier still reads one.
    for name in ["adm_nbf", "adm_exp"] {
        let claims = person(name, Some("1789000000"));
        assert_eq!(take(Kind::Pid, claims.clone()), Ok(Kind::Pid));
        let error = Err(AttestationError::NotAllowed(name));
        assert_eq!(check_issuance(Kind::Pid, &issuance(claims)), error);
    }

    // A verifier accepts a domestic type that does not state the common one.
    let domestic = person("vct", Some(r#""urn:eudi:pid:de:1""#));
    assert_eq!(take(Kind::Pid, domestic), Ok(Kind::Pid));
}

#[test]
fn a_claim_of_no_common_attribute_needs_a_domestic_type() {
    let common = r#"["urn:eudi:pid:1"]"#;
    // An entry of `aka_vcts` does not make the common type a domestic one.
    let mut foreign = person("tax_class", Some("4"));
    foreign.push(
        "aka_vcts".to_owned(),
        json::read(r#"["urn:test:x"]"#).unwrap(),
    );
    let error = Err(AttestationError::Domestic);
    assert_eq!(check_issuance(Kind::Pid, &issuance(foreign)), error);
    for (name, value) in [
        ("tax_class", "4"),
        ("category", r#""resident""#),
        ("address", r#"{"country":"IT","floor":"3"}"#),
        ("place_of_birth", r#"{"country":"IT","hospital":"A"}"#),
    ] {
        let claims = person(name, Some(value));
        let error = Err(AttestationError::Domestic);
        assert_eq!(
            check_issuance(Kind::Pid, &issuance(claims.clone())),
            error,
            "{name}"
        );
        // A verifier leaves the fault to the provider and reads the claims that it knows.
        assert_eq!(take(Kind::Pid, claims.clone()), Ok(Kind::Pid));
        let own = issuance(domestic(claims, common));
        assert_eq!(check_issuance(Kind::Pid, &own), Ok(()), "{name}");
    }
    let technical = r#"{"iat":1789000000,"jti":"j","sub":"s","evidence":[],"oneTime":null,
        "status":{"status_list":{"idx":0,"uri":"https://provider.test/status"}}}"#;
    let mut claims = object(PERSON);
    for (name, value) in object(technical).iter() {
        claims.push(name.to_owned(), value.clone());
    }
    assert_eq!(check_issuance(Kind::Pid, &issuance(claims)), Ok(()));
}

const EVERY: [Kind; 3] = [Kind::Qualified, Kind::PublicSector, Kind::NonQualified];

/// A short-lived attestation of `kind`, with these claims too.
fn named(kind: Kind, more: &str) -> Issuance<'static> {
    let category = match kind {
        Kind::Qualified => r#","shortLived":null,"category":"urn:etsi:esi:eaa:eu:qualified""#,
        Kind::PublicSector => r#","shortLived":null,"category":"urn:etsi:esi:eaa:eu:pub""#,
        _ => "",
    };
    issuance(age(&format!("{category}{more}")))
}

#[test]
fn an_attestation_names_its_parties_as_its_kind_allows() {
    let form = AttestationError::Form;
    let refused = AttestationError::NotAllowed;
    let missing = AttestationError::Missing;
    // The last column says whether a verifier sees the fault.
    let special = &EVERY[..2];
    let other = &EVERY[2..];
    for (kinds, more, expected, is_seen) in [
        (&EVERY[..], r#","sub":"s""#, None, true),
        (&EVERY, r#","also_known_as":"p""#, None, true),
        (other, "", None, true),
        (special, "", Some(missing("sub")), false),
        (
            &EVERY,
            r#","sub":"s","also_known_as":"p""#,
            Some(refused("also_known_as")),
            true,
        ),
        (
            &EVERY,
            r#","also_known_as":7"#,
            Some(form("also_known_as")),
            true,
        ),
        (
            &EVERY,
            r#","sub":"s","issuing_authority":[]"#,
            Some(form("issuing_authority")),
            true,
        ),
        (
            &EVERY,
            r#","sub":"s","issuing_country":"de""#,
            Some(form("issuing_country")),
            true,
        ),
        (
            &EVERY,
            r#","sub":"s","iss_reg_id":1"#,
            Some(form("iss_reg_id")),
            true,
        ),
        (
            special,
            r#","sub":"s","subAttrs":{"sub_id":"t","attrs":[]}"#,
            Some(refused("subAttrs")),
            true,
        ),
        (
            other,
            r#","subAttrs":{"sub_id":"t","attrs":[]}"#,
            None,
            true,
        ),
        (
            other,
            r#","subAttrs":{"sub_aka":"t","attrs":[]}"#,
            None,
            true,
        ),
        (
            other,
            r#","subAttrs":{"attrs":[]}"#,
            Some(missing("subAttrs.sub_id")),
            false,
        ),
        (
            other,
            r#","subAttrs":{"sub_id":"t"}"#,
            Some(missing("subAttrs.attrs")),
            false,
        ),
    ] {
        for kind in kinds {
            let one = named(*kind, more);
            let expected = expected.map_or(Ok(()), Err);
            assert_eq!(check_issuance(*kind, &one), expected, "{kind:?} {more}");
            let taken = take(*kind, one.claims);
            let expected = if is_seen { expected } else { Ok(()) };
            assert_eq!(taken.map(|_| ()), expected, "{kind:?} {more}");
        }
    }
}

#[test]
fn the_attributes_of_another_entity_name_it_once() {
    for value in [
        "1",
        r#"{"sub_id":1,"attrs":[]}"#,
        r#"{"sub_aka":1,"attrs":[]}"#,
        r#"{"sub_id":"t","attrs":1}"#,
        r#"{"sub_id":"t","sub_aka":"u","attrs":[]}"#,
    ] {
        let one = named(Kind::NonQualified, &format!(r#","subAttrs":{value}"#));
        let error = AttestationError::Form("subAttrs");
        assert_eq!(check_issuance(Kind::NonQualified, &one), Err(error));
        assert_eq!(take(Kind::NonQualified, one.claims), Err(error));
    }
}

/// A certificate in the header names the issuer.
#[test]
fn no_claim_repeats_what_a_qualified_certificate_says() {
    for (name, value) in [
        ("issuing_authority", "A"),
        ("issuing_country", "DE"),
        ("iss_reg_id", "VATDE-1"),
    ] {
        for kind in EVERY {
            let mut one = named(kind, &format!(r#","sub":"s","{name}":"{value}""#));
            assert_eq!(check_issuance(kind, &one), Ok(()));
            one.header
                .push("x5c".to_owned(), json::read(r#"["AA=="]"#).unwrap());
            let is_special = kind != Kind::NonQualified;
            let expected = if is_special {
                Err(AttestationError::NotAllowed(name))
            } else {
                Ok(())
            };
            assert_eq!(check_issuance(kind, &one), expected, "{kind:?}");
        }
    }
}

/// The examples of ETSI EN 319 412-1, clause 5.1.4, and neighbors with one fault.
#[test]
fn a_registration_number_has_the_structure_of_its_scheme() {
    for (number, holds) in [
        ("VATBE-0876866142", true),
        ("VATEL-123456789", true),
        ("EI:SE-5567971433", true),
        ("NTRDE-D2601V.HRB12345", true),
        ("NTRDE+BY-12345", true),
        ("LEIXG-529900T8BM49AURSDO55", true),
        ("LEIDE-529900T8BM49AURSDO55", false),
        ("VATDE+BY-12345", false),
        ("NTRDE+BYXX-12345", false),
        ("NTRDE+-12345", false),
        ("ABCDE-12345", false),
        ("::SE-1", false),
        ("VATde-12345", false),
        ("VATDE-", false),
        ("VATDE12345", false),
        ("é-1", false),
    ] {
        for kind in EVERY {
            let one = named(kind, &format!(r#","sub":"s","iss_reg_id":"{number}""#));
            let is_free = kind == Kind::NonQualified;
            let expected = if holds || is_free {
                Ok(())
            } else {
                Err(AttestationError::Form("iss_reg_id"))
            };
            assert_eq!(check_issuance(kind, &one), expected, "{kind:?} {number}");
        }
    }
}

/// `PSD` has an extended structure that is not checked, so no such number passes.
#[test]
fn a_registration_number_of_a_payment_service_provider_is_not_supported() {
    for (number, expected) in [
        (
            "PSDDE-BAFIN-123456",
            AttestationError::Unsupported("iss_reg_id"),
        ),
        ("PSDDE-X", AttestationError::Unsupported("iss_reg_id")),
        ("PSDde-X", AttestationError::Form("iss_reg_id")),
    ] {
        for kind in [Kind::Qualified, Kind::PublicSector] {
            let one = named(kind, &format!(r#","sub":"s","iss_reg_id":"{number}""#));
            assert_eq!(
                check_issuance(kind, &one),
                Err(expected),
                "{kind:?} {number}"
            );
        }
        // A non-qualified attestation needs no structure at all.
        let free = named(
            Kind::NonQualified,
            &format!(r#","sub":"s","iss_reg_id":"{number}""#),
        );
        assert_eq!(
            check_issuance(Kind::NonQualified, &free),
            Ok(()),
            "{number}"
        );
    }
}

#[test]
fn a_holder_cannot_hide_the_choice_of_use_or_of_status() {
    let qualified = r#","sub":"s","category":"urn:etsi:esi:eaa:eu:qualified""#;
    let status = r#","status":{"status_list":{"idx":0,"uri":"https://ages.test/1"}}"#;
    for (name, more) in [("oneTime", status), ("shortLived", "")] {
        let claims = age(&format!(r#"{qualified}{more},"{name}":null"#));
        let mut one = issuance(claims);
        let pointer: &'static str = Box::leak(format!("/{name}").into_boxed_str());
        one.hideable = Box::leak(vec![pointer].into_boxed_slice());
        let error = Err(AttestationError::Hideable(name));
        assert_eq!(check_issuance(Kind::Qualified, &one), error);
    }
}

#[test]
fn a_status_names_its_list_or_nothing_is_said() {
    let qualified = r#","sub":"s","category":"urn:etsi:esi:eaa:eu:qualified""#;
    let check = |status: &str| {
        check_issuance(
            Kind::Qualified,
            &issuance(age(&format!("{qualified},{status}"))),
        )
    };
    assert_eq!(
        check(r#""status":{"status_list":{"idx":0,"uri":"https://ages.test/1"}}"#),
        Ok(())
    );
    let form = Err(AttestationError::Form("status"));
    assert_eq!(check(r#""status":{}"#), form);
    assert_eq!(check(r#""status":{"status_list":{"idx":0,"uri":1}}"#), form);
    let empty = r#""status":{"status_list":{"idx":0,"uri":""}}"#;
    assert_eq!(check(empty), form);
    assert_eq!(
        check(r#""status":{"status_list":{"uri":"https://ages.test/1"}}"#),
        form
    );
}

#[test]
fn no_holder_can_hide_a_technical_claim() {
    for (pointers, name) in [
        (&["/aka_vcts"][..], "aka_vcts"),
        (&["/aka_vcts/0"], "aka_vcts"),
        (&["/cnf/jwk"], "cnf"),
        (&["/vct#integrity"], "vct#integrity"),
    ] {
        let mut one = issuance(domestic(object(PERSON), r#"["urn:eudi:pid:1"]"#));
        let all = one.hideable.iter().chain(pointers).copied();
        one.hideable = all.collect::<Vec<_>>().leak();
        let error = Err(AttestationError::Hideable(name));
        assert_eq!(check_issuance(Kind::Pid, &one), error);
    }
}

#[test]
fn the_published_text_has_two_ends_for_a_period_and_no_claim_of_the_rulebook() {
    let text = |kind, one: &Issuance<'_>| check_published_text(kind, &one.header, &one.claims);
    for (more, expected) in [
        (r#","adm_nbf":1"#, Err(AttestationError::Missing("adm_exp"))),
        (r#","adm_exp":1"#, Err(AttestationError::Missing("adm_nbf"))),
        (
            r#","adm_nbf":1,"adm_exp":"soon""#,
            Err(AttestationError::Form("adm_exp")),
        ),
        (r#","adm_nbf":1,"adm_exp":2"#, Ok(())),
    ] {
        let one = issuance(age(more));
        assert_eq!(check_issuance(Kind::NonQualified, &one), Ok(()));
        assert_eq!(take(Kind::NonQualified, age(more)), Ok(Kind::NonQualified));
        assert_eq!(text(Kind::NonQualified, &one), expected);
    }
    for (name, value, path) in [
        ("trust_anchor", r#""https://a.test""#, "trust_anchor"),
        (
            "attestation_legal_category",
            r#""PID""#,
            "attestation_legal_category",
        ),
        (
            "address",
            r#"{"house_number":"1a"}"#,
            "address.house_number",
        ),
    ] {
        let mut claims = lawful();
        claims.remove(name);
        claims.push(name.to_owned(), json::read(value).unwrap());
        let one = issuance(claims.clone());
        assert_eq!(check_issuance(Kind::Pid, &one), Ok(()));
        let error = Err(AttestationError::NotAllowed(path));
        assert_eq!(text(Kind::Pid, &one), error);
        let own = issuance(domestic(claims, r#"["urn:eudi:pid:1"]"#));
        assert_eq!(text(Kind::Pid, &own), Ok(()));
    }
}

/// `PERSON` without what only the Rulebook defines.
fn lawful() -> Object {
    let mut claims = person("address", Some(r#"{"country":"IT"}"#));
    claims.remove("trust_anchor");
    claims.remove("attestation_legal_category");
    claims
}
