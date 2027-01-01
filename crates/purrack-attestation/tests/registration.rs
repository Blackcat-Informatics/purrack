// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A synthetic registration certificate, modelled on the members that annex C of ETSI TS 119 475
//! shows, and the requests that it does and does not cover.
//!
//! OpenSSL 4.1.1 made the certificates below for synthetic subjects. They are valid from
//! 2026-01-01 00:00:00 to 2028-02-29 23:59:59. The key of `PROVIDER` is that of appendix A.3 of
//! RFC 7515.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

use purrack_attestation::{
    Entitlement, Excess, IssuerCertificateError, MAX_REGISTRATION_BYTES, RegistrationCertificate,
    RegistrationError,
};
use purrack_exchange::UnixTime;
use purrack_sdjwt::{Es256SigningKey, SdJwtError, SigningKey};
use purrack_status::Reference;
use purrdf_lex::json::{self, Value};
use thin_rust_base64::{
    Whitespace, decode_to_slice, decoded_len, encode_url_to_slice, encoded_url_len,
};

/// subject=C=DE,O=Synthetic Ages GmbH,organizationIdentifier=VATDE-123456789,CN=Ages
const SHOP: &str = "\
MIIBwjCCAWigAwIBAgIUeHJAY4kulJaSfAiDKz8q4Ch1R84wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjBUMQswCQYDVQQGEwJERTEcMBoGA1UECgwTU3ludGhldGljIEFnZXMgR21iSDEYMBYGA1UE\
YQwPVkFUREUtMTIzNDU2Nzg5MQ0wCwYDVQQDDARBZ2VzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2\
xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMohYjlraMsMCowGAYD\
VR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwCgYIKoZIzj0EAwIDSAAwRQIhAJ116sKUKDnq\
Ji7d2Nm2gONEiY3+wn04L5gi5vNr010QAiBESJwB+HaD8YvcCwMxIjaHp+A0BoRj96jZyGtXehQxkw==\
";

/// subject=C=FR,CN=Zoé Exemple
const PERSON: &str = "\
MIIBkjCCATigAwIBAgIUTSNz2/3ERjYG6OQFt/mto5GS3NAwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAkMQswCQYDVQQGEwJGUjEVMBMGA1UEAwwMWm/DqSBFeGVtcGxlMFkwEwYHKoZIzj0CAQYI\
KoZIzj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkL\
JK2KRiMohYjlraMsMCowGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBsAwCgYIKoZIzj0E\
AwIDSAAwRQIhANJZt5WXCJ4o31aZKtOIS0G/nPa49LNKslX09Qpj7p8VAiBqu89WwAL+yVZkleONd87L8jIcyjJ5\
hgu9LZEfWpmmjw==\
";

/// subject=C=EU,O=Synthetic Commission,CN=Lists
const PROVIDER: &str = "\
MIIBkDCCATagAwIBAgIUdtptVuwS4+jwmBwjPDanOSeauZQwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjA8MQswCQYDVQQGEwJFVTEdMBsGA1UECgwUU3ludGhldGljIENvbW1pc3Npb24xDjAMBgNV\
BAMMBUxpc3RzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvR\
VEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMohYjlraMSMBAwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMC\
A0gAMEUCIQCZgG71qm587QPNJVH28N3xVvzmAYKxSCWgma1TzHErEgIgH5z2a9QkOpe19PYqJ6vIOiyOQmfegARQ\
3xAmep3WvOg=\
";

/// The private key of appendix A.3 of RFC 7515.
const D: [u8; 32] = [
    142, 155, 16, 158, 113, 144, 152, 191, 152, 4, 135, 223, 31, 93, 119, 233, 203, 41, 96, 110,
    190, 210, 38, 59, 95, 87, 194, 19, 223, 132, 244, 178,
];

/// 2026-09-21T14:13:20Z.
const NOW: UnixTime = UnixTime::from_micros(1_790_000_000_000_000);

/// Issued on 2026-09-01 and valid until the same time a year later, the latest that is permitted.
const SHOP_REGISTRATION: &str = r#"{
  "name": "Ages",
  "sub_ln": "Synthetic Ages GmbH",
  "sub": "VATDE-123456789",
  "country": "DE",
  "registry_uri": "https://registrar.test",
  "entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
  "privacy_policy": "https://shop.test/privacy",
  "policy_id": ["0.4.0.19475.3.1"],
  "iat": 1788220800,
  "exp": 1819756800,
  "status": {"status_list": {"idx": 4, "uri": "https://provider.test/status/1"}},
  "purpose": [{"lang": "en", "value": "Check the age"}],
  "credentials": [
    {"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1", "urn:eudi:pid:de:1"]},
     "claim": [{"path": ["age_equal_or_over", "18"]}, {"path": ["address"]}]},
    {"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]},
     "claim": [{"path": ["nationalities", null]}, {"path": ["sex"], "values": [1, 2]}]},
    {"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:test:card"]}},
    {"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
     "claim": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}
  ]
}"#;

fn der(text: &str) -> Vec<u8> {
    let mut der = vec![0; decoded_len(text.as_bytes(), Whitespace::Refuse).unwrap()];
    decode_to_slice(text.as_bytes(), Whitespace::Refuse, &mut der).unwrap();
    der
}

fn url(bytes: &[u8]) -> String {
    let mut text = vec![0; encoded_url_len(bytes.len()).unwrap()];
    encode_url_to_slice(bytes, &mut text).unwrap();
    String::from_utf8(text).unwrap()
}

fn sign(header: &str, payload: &str) -> String {
    let message = format!("{}.{}", url(header.as_bytes()), url(payload.as_bytes()));
    let key = Es256SigningKey::from_scalar(&D).unwrap();
    let signature = key.sign(message.as_bytes()).unwrap();
    format!("{message}.{}", url(&signature))
}

fn header(typ: &str, provider: &str) -> String {
    format!(r#"{{"typ":"{typ}","alg":"ES256","iat":1788220800,"x5c":["{provider}"]}}"#)
}

fn read_at(text: &str, now: UnixTime) -> Result<RegistrationCertificate, RegistrationError> {
    RegistrationCertificate::read(text, &der(PROVIDER), now)
}

fn read(payload: &str) -> Result<RegistrationCertificate, RegistrationError> {
    read_at(&sign(&header("rc-wrp+jwt", PROVIDER), payload), NOW)
}

/// `SHOP_REGISTRATION` with `new` in the place of `old`.
fn changed(old: &str, new: &str) -> String {
    assert!(SHOP_REGISTRATION.contains(old), "{old}");
    SHOP_REGISTRATION.replacen(old, new, 1)
}

/// The credential queries of this JSON array.
fn queries(text: &str) -> Vec<Value> {
    let queries = json::read(text).unwrap();
    queries.as_array().unwrap().clone()
}

fn shop() -> RegistrationCertificate {
    read(SHOP_REGISTRATION).unwrap()
}

/// What `SHOP_REGISTRATION` does not cover in this list of credential queries.
fn excess(text: &str) -> Result<Vec<Excess>, RegistrationError> {
    shop().excess(&queries(text))
}

/// One query for the type `vct` of the format `dc+sd-jwt`.
fn query(vct: &str, claims: &str) -> String {
    format!(
        r#"[{{"id": "q", "format": "dc+sd-jwt", "meta": {{"vct_values": [{vct}]}}, "claims": [{claims}]}}]"#
    )
}

#[test]
fn a_signed_registration_names_its_party_and_its_rights() {
    let shop = shop();
    assert_eq!(shop.subject(), "VATDE-123456789");
    assert_eq!(shop.intermediary(), None);
    assert_eq!(shop.entitlements(), [Entitlement::ServiceProvider]);
    let name = shop.claims().get("name").and_then(Value::as_str);
    assert_eq!(name, Some("Ages"));
    // The reader of status lists takes the same claims.
    let status = Reference::of(shop.claims(), "provider").unwrap().unwrap();
    assert_eq!(
        (status.uri(), status.index()),
        ("https://provider.test/status/1", 4)
    );
}

#[test]
fn an_entitlement_is_a_uri_or_an_object_identifier_of_the_annex() {
    let uri = "https://uri.etsi.org/19475/Entitlement/Service_Provider";
    let read = |new: &str| {
        let shop = read(&changed(&format!("[\"{uri}\"]"), new));
        shop.map(|shop| shop.entitlements().to_vec())
    };
    assert_eq!(
        read(
            r#"["0.4.0.19475.1.5", "https://uri.etsi.org/19475/Entitlement/rQSigCDs_Provider",
            "0.4.0.19475.1.10", "https://uri.etsi.org/19475/SubEntitlement/psp/psp-as"]"#
        ),
        Ok(vec![
            Entitlement::PidProvider,
            Entitlement::RemoteSignatureDeviceProvider,
            Entitlement::RemoteCreationProvider,
        ])
    );
    for none in [
        "[]",
        r#"["0.4.0.19475.1.0"]"#,
        r#"["0.4.0.19475.1.11"]"#,
        r#"["https://uri.etsi.org/19475/SubEntitlement/psp/psp-as"]"#,
        r#""https://uri.etsi.org/19475/Entitlement/PID_Provider""#,
    ] {
        assert_eq!(
            read(none),
            Err(RegistrationError::Field("entitlements")),
            "{none}"
        );
    }
}

#[test]
fn the_request_comes_from_the_registered_party_or_its_intermediary() {
    let shop = shop();
    assert_eq!(shop.check_requester(&der(SHOP)), Ok(()));
    for other in [PERSON, PROVIDER] {
        assert_eq!(
            shop.check_requester(&der(other)),
            Err(RegistrationError::Requester)
        );
    }
    assert!(matches!(
        shop.check_requester(&[1]),
        Err(RegistrationError::Access(_))
    ));

    // The party of `SHOP` acts for another one.
    let sub = r#""sub": "VATDE-123456789","#;
    let acts =
        r#""sub": "LEIXG-FINAL", "intermediary": {"sub": "VATDE-123456789", "name": "Ages"},"#;
    let through = read(&changed(sub, acts)).unwrap();
    assert_eq!(through.subject(), "LEIXG-FINAL");
    assert_eq!(through.intermediary(), Some("VATDE-123456789"));
    assert_eq!(through.check_requester(&der(SHOP)), Ok(()));

    // With an intermediary the relying party does not make the request itself.
    let sent = r#""sub": "VATDE-123456789", "intermediary": {"sub": "LEIXG-OTHER"},"#;
    let sent = read(&changed(sub, sent)).unwrap();
    assert_eq!(
        sent.check_requester(&der(SHOP)),
        Err(RegistrationError::Requester)
    );
}

#[test]
fn an_actor_that_is_not_the_intermediary_is_refused() {
    let with = |members: &str| read(&changed("\"name\"", &format!("{members}, \"name\"")));
    let both = r#""intermediary": {"sub": "A"}, "act": {"sub": "A"}"#;
    assert_eq!(with(both).unwrap().intermediary(), Some("A"));
    for (members, field) in [
        (r#""act": {"sub": "A"}"#, "act"),
        (
            r#""intermediary": {"sub": "A"}, "act": {"sub": "B"}"#,
            "act",
        ),
        (r#""intermediary": {"name": "A"}"#, "intermediary"),
        (r#""intermediary": {"sub": ""}"#, "intermediary"),
    ] {
        assert_eq!(
            with(members).unwrap_err(),
            RegistrationError::Field(field),
            "{members}"
        );
    }
}

#[test]
fn a_request_within_the_registration_has_no_excess() {
    for (vct, claims) in [
        (
            r#""urn:eudi:pid:1""#,
            r#"{"path": ["age_equal_or_over", "18"]}"#,
        ),
        (
            r#""urn:eudi:pid:1""#,
            r#"{"path": ["address", "locality"]}, {"path": ["nationalities", 0]}"#,
        ),
        (
            r#""urn:eudi:pid:1""#,
            r#"{"path": ["nationalities", null]}, {"path": ["sex"], "values": [2]}"#,
        ),
        (
            r#""urn:eudi:pid:1", "urn:eudi:pid:de:1""#,
            r#"{"path": ["address"]}"#,
        ),
    ] {
        assert_eq!(excess(&query(vct, claims)), Ok(Vec::new()), "{claims}");
    }
    let bare = r#"[{"id": "q", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:test:card"]}},
        {"id": "m", "format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
         "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}]"#;
    assert_eq!(excess(bare), Ok(Vec::new()));
}

#[test]
fn a_claim_that_is_not_registered_is_excess() {
    let first = vec![Excess::Claim { query: 0, claim: 0 }];
    for (name, vct, claim) in [
        (
            "another claim",
            r#""urn:eudi:pid:1""#,
            r#"{"path": ["family_name"]}"#,
        ),
        (
            "the whole of a registered part",
            r#""urn:eudi:pid:1""#,
            r#"{"path": ["age_equal_or_over"]}"#,
        ),
        (
            "a claim of one type of two",
            r#""urn:eudi:pid:1", "urn:eudi:pid:de:1""#,
            r#"{"path": ["nationalities", 0]}"#,
        ),
        ("any value", r#""urn:eudi:pid:1""#, r#"{"path": ["sex"]}"#),
        (
            "another value",
            r#""urn:eudi:pid:1""#,
            r#"{"path": ["sex"], "values": [1, 3]}"#,
        ),
        (
            "a type without claims",
            r#""urn:test:card""#,
            r#"{"path": ["number"]}"#,
        ),
    ] {
        assert_eq!(excess(&query(vct, claim)), Ok(first.clone()), "{name}");
    }
    let second = r#"{"path": ["address"]}, {"path": ["birthdate"]}"#;
    assert_eq!(
        excess(&query(r#""urn:eudi:pid:1""#, second)),
        Ok(vec![Excess::Claim { query: 0, claim: 1 }])
    );
    // A registered element of an array is not the whole array.
    let registered = changed("[\"nationalities\", null]", "[\"nationalities\", 0]");
    let every = query(
        r#""urn:eudi:pid:1""#,
        r#"{"path": ["nationalities", null]}"#,
    );
    let found = read(&registered).unwrap().excess(&queries(&every));
    assert_eq!(found, Ok(first.clone()));
    let element = r#"[{"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
        "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "family_name"]}]}]"#;
    assert_eq!(excess(element), Ok(first));
}

#[test]
fn a_credential_that_is_not_registered_is_excess() {
    let registered = r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}}"#;
    for other in [
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1", "urn:test:other"]}}"#,
        r#"{"format": "mso_mdoc", "meta": {"doctype_value": "urn:eudi:pid:1"}}"#,
        r#"{"format": "jwt_vc_json", "meta": {"type_values": [["VerifiableCredential"]]}}"#,
    ] {
        let found = excess(&format!("[{registered}, {other}]"));
        assert_eq!(found, Ok(vec![Excess::Credential(1)]), "{other}");
    }
    let none = read(&changed("\"credentials\"", "\"other\"")).unwrap();
    let found = none.excess(&queries(&format!("[{registered}]")));
    assert_eq!(found, Ok(vec![Excess::Credential(0)]));
}

#[test]
fn a_query_that_cannot_be_compared_is_refused() {
    for query in [
        "1",
        r#"{"format": "dc+sd-jwt"}"#,
        r#"{"format": "dc+sd-jwt", "meta": {}}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": []}}"#,
        r#"{"format": "mso_mdoc", "meta": {}}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": []}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": ["address"]}], "claims": [{"path": ["family_name"]}]}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": ["address"], "path": ["family_name"]}]}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"], "vct_values": ["urn:test:other"]}}"#,
        r#"{"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claims": [{"path": ["eu.europa.ec.eudi.pid.1"]}]}"#,
        r#"{"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18", "more"]}]}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": {}}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": []}]}"#,
        r#"{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": [-1]}]}"#,
    ] {
        let found = excess(&format!("[{query}]"));
        assert_eq!(found, Err(RegistrationError::Query(0)), "{query}");
    }
}

#[test]
fn a_registration_outside_its_time_is_refused() {
    let text = sign(&header("rc-wrp+jwt", PROVIDER), SHOP_REGISTRATION);
    let at = |seconds: u64| read_at(&text, UnixTime::from_micros(seconds * 1_000_000)).map(|_| ());
    assert_eq!(at(1_788_220_799), Err(RegistrationError::NotYetValid));
    assert_eq!(at(1_788_220_800), Ok(()));
    assert_eq!(at(1_819_756_799), Ok(()));
    assert_eq!(at(1_819_756_800), Err(RegistrationError::Expired));
    let exp = "\"exp\": 1819756800,";
    assert!(read(&changed(exp, "")).is_ok());
    for refused in [
        "\"exp\": 1819756801,",
        "\"exp\": 1788220799,",
        "\"exp\": \"1819756800\",",
    ] {
        let found = read(&changed(exp, refused));
        assert_eq!(
            found.unwrap_err(),
            RegistrationError::Field("exp"),
            "{refused}"
        );
    }
    let from = |nbf: &str| read(&changed(exp, &format!("{exp} \"nbf\": {nbf},"))).map(|_| ());
    assert_eq!(from("1790000000"), Ok(()));
    assert_eq!(from("1790000001"), Err(RegistrationError::NotYetValid));
    assert_eq!(from("\"1790000000\""), Err(RegistrationError::Field("nbf")));
    // The certificate of the provider ends on 2028-02-29.
    let later = sign(&header("rc-wrp+jwt", PROVIDER), &changed(exp, ""));
    let found = read_at(&later, UnixTime::from_micros(1_840_000_000_000_000));
    assert_eq!(found.unwrap_err(), RegistrationError::SignerPeriod);
}

#[test]
fn a_registration_without_a_claim_that_it_needs_is_refused() {
    for (old, new, field) in [
        ("\"sub\":", "\"other\":", "sub"),
        ("\"VATDE-123456789\"", "\"\"", "sub"),
        ("\"iat\":", "\"other\":", "iat"),
        ("\"status\":", "\"other\":", "status"),
        ("\"idx\": 4", "\"idx\": \"4\"", "status"),
        ("\"entitlements\":", "\"other\":", "entitlements"),
        ("\"vct_values\"", "\"other\"", "credentials"),
        ("[\"address\"]", "\"address\"", "credentials"),
        ("\"age_over_18\"", "null", "credentials"),
    ] {
        let found = read(&changed(old, new)).unwrap_err();
        assert_eq!(found, RegistrationError::Field(field), "{old}");
    }
}

#[test]
fn a_registration_that_the_provider_did_not_sign_is_refused() {
    let with = |header: &str| read_at(&sign(header, SHOP_REGISTRATION), NOW).unwrap_err();
    assert_eq!(
        with(&header("JWT", PROVIDER)),
        RegistrationError::Header("typ")
    );
    let other = IssuerCertificateError::Other("x5c");
    assert_eq!(
        with(&header("rc-wrp+jwt", SHOP)),
        RegistrationError::Signer(other)
    );
    let good = header("rc-wrp+jwt", PROVIDER);
    assert_eq!(
        with(&good.replace("\"x5c\"", "\"x5d\"")),
        RegistrationError::Header("x5c")
    );
    assert_eq!(
        with(&good.replace("\"iat\"", "\"at\"")),
        RegistrationError::SigningTime
    );
    let none = with(&good.replace("ES256", "none"));
    assert_eq!(none, RegistrationError::Form(SdJwtError::Algorithm));

    let text = sign(&good, SHOP_REGISTRATION);
    let (message, _) = text.rsplit_once('.').unwrap();
    let (_, signature) = sign(&good, "{}")
        .rsplit_once('.')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .unwrap();
    let swapped = read_at(&format!("{message}.{signature}"), NOW);
    assert_eq!(swapped.unwrap_err(), RegistrationError::Signature);
    let large = "a".repeat(MAX_REGISTRATION_BYTES + 1);
    assert_eq!(
        read_at(&large, NOW).unwrap_err(),
        RegistrationError::TooLarge
    );
}
