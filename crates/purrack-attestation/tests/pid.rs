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
    "nbf": 1789000000, "exp": 1790600000, "cnf": {"jwk": {"kty": "EC"}},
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
    // A domestic type can add claims, and need not add an age.
    let domestic = |types: &str| {
        let mut claims = person("vct", Some(r#""urn:eudi:pid:de:1""#));
        claims.push("aka_vcts".to_owned(), json::read(types).unwrap());
        check_issuance(Kind::Pid, &issuance(claims))
    };
    assert_eq!(domestic(r#"["urn:eudi:pid:1"]"#), Ok(()));
    let unrelated = Err(AttestationError::Missing("aka_vcts"));
    assert_eq!(domestic(r#"["urn:eudi:pid:de:0"]"#), unrelated);
    assert_eq!(check("vct", Some(r#""urn:eudi:pid:de:1""#)), unrelated);
    assert_eq!(check("tax_class", Some("4")), Ok(()));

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
        ("vct#integrity", "1", "vct#integrity"),
        ("adm_exp", r#""soon""#, "adm_exp"),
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

/// An attestation of an age, with these claims too.
fn age(more: &str) -> Object {
    object(&format!(
        r#"{{"iss":"https://ages.test","vct":"urn:test:age:1","vct#integrity":"sha256-AA==",
            "nbf":1789000000,"exp":1790600000,"age_over_18":true{more}}}"#
    ))
}

#[test]
fn an_attestation_keeps_to_its_kind() {
    let qualified = r#","category":"urn:etsi:esi:eaa:eu:qualified""#;
    let public = r#","category":"urn:etsi:esi:eaa:eu:pub""#;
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
        person("category", Some(r#""urn:etsi:esi:eaa:eu:qualified""#)),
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
fn an_issuer_states_what_its_kind_needs() {
    let qualified = r#","category":"urn:etsi:esi:eaa:eu:qualified""#;
    let check = |kind, more: &str| check_issuance(kind, &issuance(age(more)));
    let with = |more: &str| check(Kind::Qualified, &format!("{qualified}{more}"));
    let missing = |name| Err(AttestationError::Missing(name));
    let status = r#","status":{"status_list":{"idx":0,"uri":"https://ages.test/1"}}"#;
    assert_eq!(with(status), Ok(()));
    assert_eq!(with(r#","shortLived":null,"oneTime":null"#), Ok(()));
    assert_eq!(with(""), missing("status"));
    assert_eq!(
        with(&format!(r#"{status},"shortLived":null"#)),
        Err(AttestationError::NotAllowed("status"))
    );
    assert_eq!(check(Kind::PublicSector, status), missing("category"));
    assert_eq!(check(Kind::NonQualified, ""), Ok(()));
    let half = check(Kind::NonQualified, r#","adm_nbf":1"#);
    assert_eq!(half, missing("adm_exp"));
    let half = check(Kind::NonQualified, r#","adm_exp":1"#);
    assert_eq!(half, missing("adm_nbf"));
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
    let whole = issuance(object(PERSON));
    assert_eq!(text(Kind::Pid, &whole), Ok(()));

    let plain = person("vct#integrity", None);
    assert_eq!(take(Kind::Pid, plain.clone()), Ok(Kind::Pid));
    let plain = issuance(plain);
    assert_eq!(check_issuance(Kind::Pid, &plain), Ok(()));
    assert_eq!(text(Kind::Pid, &plain), missing("vct#integrity"));

    for name in ["x5u", "x5t#S256"] {
        let mut one = issuance(object(PERSON));
        one.header.remove(name);
        assert_eq!(check_issuance(Kind::Pid, &one), Ok(()));
        assert_eq!(text(Kind::Pid, &one), missing(name));
        assert_eq!(text(Kind::NonQualified, &one), Ok(()));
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
