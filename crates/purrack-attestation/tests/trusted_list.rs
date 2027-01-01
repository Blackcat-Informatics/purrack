// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A synthetic list of providers of person identification data, and what a verifier does not
//! accept.
//!
//! OpenSSL 4.1.1 made the certificates below for synthetic subjects. `SEAL`, `CURVE`,
//! `PERSON` and `COMMISSION` are valid from 2026-01-01 00:00:00 to 2028-02-29 23:59:59,
//! and except for `CURVE` their key is that of appendix A.3 of RFC 7515. The authorities for
//! access certificates and what they issued have keys made for them. Those authorities are valid
//! from 2026 to 2030, except `ENDED`, and the certificates that they issued in September 2026.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

use purrack_attestation::{
    IssuerCertificate, IssuerCertificateError, ListProfile, MAX_LIST_BYTES, ServiceType,
    TrustedList, TrustedListError,
};
use purrack_exchange::UnixTime;
use purrack_sdjwt::{Es256SigningKey, Jws, SdJwtError, SigningKey};
use purrack_status::{Freshness, Reference, Status, StatusError, StatusListToken, Trust};
use purrdf_lex::json::{self, Value};
use thin_rust_base64::{
    Whitespace, decode_to_slice, decoded_len, encode_url_to_slice, encoded_url_len,
};
use thin_rust_sha2::Sha256;

/// subject=C=DE,O=Synthetic Ages GmbH,organizationIdentifier=VATDE-123456789,CN=Ages
const SEAL: &str = "\
MIIBwjCCAWigAwIBAgIUeHJAY4kulJaSfAiDKz8q4Ch1R84wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjBUMQswCQYDVQQGEwJERTEcMBoGA1UECgwTU3ludGhldGljIEFnZXMgR21iSDEYMBYGA1UE\
YQwPVkFUREUtMTIzNDU2Nzg5MQ0wCwYDVQQDDARBZ2VzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2\
xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMohYjlraMsMCowGAYD\
VR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwCgYIKoZIzj0EAwIDSAAwRQIhAJ116sKUKDnq\
Ji7d2Nm2gONEiY3+wn04L5gi5vNr010QAiBESJwB+HaD8YvcCwMxIjaHp+A0BoRj96jZyGtXehQxkw==\
";

/// subject=C=DE,CN=Curve
const CURVE: &str = "\
MIIBmDCCAT6gAwIBAgIUWXnoRFi8tzTh+vnyagfCPMvVKIMwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAdMQswCQYDVQQGEwJERTEOMAwGA1UEAwwFQ3VydmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNi\
AAQqOLsKaXNo2IoWM+B3VJyqe2qchepIlXw034gnqqEnoW1+Z17O6T2FP+fyF30X5Nwfi93QxRy7i87H0pBl7nVD\
AYBGLwgXheJ99fmv9saO71aRowqQQuH08hOI09dhWb+jHDAaMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwCgYI\
KoZIzj0EAwIDSAAwRQIhAKEda1CeALnS6vzc/uL6KbKOx7WabLB5T/Lu4xgpo3pUAiA06SCUW1uJ6HX6mU127bdE\
CLpR+O3geWvZwAan4Cswaw==\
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
const COMMISSION: &str = "\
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

/// 2026-09-21, after the list was issued.
const NOW: UnixTime = UnixTime::from_micros(1_790_000_000_000_000);

/// 2027-03-01T00:00:00Z, the next update of `LIST`.
const NEXT: u64 = 1_803_859_200_000_000;

/// The certificates of the two services are only bytes, since a match of bytes does
/// not read a listed one.
const LIST: &str = r#"{"LoTE": {
  "ListAndSchemeInformation": {
    "LoTEVersionIdentifier": 1,
    "LoTESequenceNumber": 7,
    "LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
    "SchemeOperatorName": [{"lang": "en", "value": "Synthetic Commission"}],
    "SchemeInformationURI": [
      {"lang": "en", "uriValue": "https://lists.test/about"},
      {"lang": "en", "uriValue": "https://lists.test/earlier"}
    ],
    "StatusDeterminationApproach": "http://uri.etsi.org/19602/PIDProvidersList/StatusDetn/EU",
    "SchemeTypeCommunityRules": [
      {"lang": "en", "uriValue": "http://uri.etsi.org/19602/PIDProviders/schemerules/EU"}
    ],
    "SchemeTerritory": "EU",
    "PointersToOtherLoTE": [{
      "LoTELocation": "https://lists.test/pid",
      "LoTEQualifiers": [{"LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList"}]
    }],
    "ListIssueDateTime": "2026-09-01T00:00:00Z",
    "NextUpdate": "2027-03-01T00:00:00Z"
  },
  "TrustedEntitiesList": [{
    "TrustedEntityInformation": {
      "TEName": [{"lang": "fr", "value": "Identité"}, {"lang": "en", "value": "Identity"}]
    },
    "TrustedEntityServices": [{"ServiceInformation": {
      "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
      "ServiceDigitalIdentity": {"X509Certificates": [{"val": "AQID"}]}
    }}, {"ServiceInformation": {
      "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Revocation",
      "ServiceDigitalIdentity": {"X509Certificates": [{"val": "BAUG"}]}
    }}]
  }]
}}"#;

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

/// A provider with these services, each with its certificate.
fn provider(services: &[(&str, &str)]) -> String {
    let services: Vec<_> = services
        .iter()
        .map(|(kind, certificate)| {
            format!(
                r#"{{"ServiceInformation": {{
                    "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/{kind}",
                    "ServiceDigitalIdentity": {{"X509Certificates": [{{"val": "{certificate}"}}]}}
                }}}}"#
            )
        })
        .collect();
    format!(
        r#"{{"TrustedEntityInformation": {{"TEName": [{{"lang": "en", "value": "Identity"}}]}},
            "TrustedEntityServices": [{}]}}"#,
        services.join(",")
    )
}

/// A header that names the certificate `text` by its digest.
fn header(text: &str) -> String {
    let digest = url(&Sha256::digest(&der(text)));
    format!(r#"{{"alg":"ES256","iat":1788220800,"x5t#S256":"{digest}"}}"#)
}

fn sign(header: &str, payload: &str, scalar: &[u8; 32]) -> String {
    let message = format!("{}.{}", url(header.as_bytes()), url(payload.as_bytes()));
    let key = Es256SigningKey::from_scalar(scalar).unwrap();
    let signature = key.sign(message.as_bytes()).unwrap();
    format!("{message}.{}", url(&signature))
}

/// `LIST` with `new` in the place of `old`.
fn changed(old: &str, new: &str) -> String {
    assert!(LIST.contains(old), "{old}");
    LIST.replacen(old, new, 1)
}

fn read_at(
    text: &str,
    now: UnixTime,
    last_accepted: Option<u64>,
) -> Result<TrustedList, TrustedListError> {
    TrustedList::read(text, ListProfile::Pid, &der(COMMISSION), now, last_accepted)
}

fn read(payload: &str) -> Result<TrustedList, TrustedListError> {
    read_at(&sign(&header(COMMISSION), payload, &D), NOW, None)
}

/// `LIST` under this header.
fn read_with_header(header: &str) -> Result<TrustedList, TrustedListError> {
    read_at(&sign(header, LIST, &D), NOW, None)
}

fn refusal(payload: &str) -> TrustedListError {
    read(payload).unwrap_err()
}

#[test]
fn a_signed_list_names_its_providers() {
    let list = read(LIST).unwrap();
    assert_eq!(list.sequence_number(), 7);
    assert_eq!(list.next_update(), UnixTime::from_micros(NEXT));
    let issuance = list.provider(&[1, 2, 3], ServiceType::Issuance, NOW);
    assert_eq!(issuance, Ok(Some("Identity")));
    let revocation = list.provider(&[4, 5, 6], ServiceType::Revocation, NOW);
    assert_eq!(revocation, Ok(Some("Identity")));
    // A certificate for one service is not one for the other.
    assert_eq!(
        list.provider(&[4, 5, 6], ServiceType::Issuance, NOW),
        Ok(None)
    );
    assert_eq!(list.provider(&[1, 2], ServiceType::Issuance, NOW), Ok(None));

    // The header can name the certificate by `x5c`.
    let chain = format!(r#"{{"alg":"ES256","iat":1,"x5c":["{COMMISSION}"]}}"#);
    assert!(read_with_header(&chain).is_ok());

    // A list with no provider has no list of them.
    let (head, _) = LIST.split_once(",\n  \"TrustedEntitiesList\"").unwrap();
    let empty = read(&format!("{head}}}}}")).unwrap();
    assert_eq!(
        empty.provider(&[1, 2, 3], ServiceType::Issuance, NOW),
        Ok(None)
    );
}

/// The status list of a provider, signed by the key of the certificate `text`, which its header
/// names. The index 1 is valid and the index 3 is not, as in RFC 10100, section 4.1.
fn status_list(text: &str) -> String {
    let header = format!(r#"{{"alg":"ES256","typ":"statuslist+jwt","x5c":["{text}"]}}"#);
    let claims = r#"{"sub":"https://status.test/1","iat":1789999000,
        "status_list":{"bits":1,"lst":"eNrbuRgAAhcBXQ"}}"#;
    sign(&header, claims, &D)
}

#[test]
fn a_provider_states_the_status_of_its_own_credentials() {
    let (issuer, signer) = (der(PERSON), der(SEAL));
    // One provider lists `PERSON` for issuance and `SEAL` for revocation, and another one
    // lists `COMMISSION` for revocation alone.
    let providers = format!(
        r#""TrustedEntitiesList": [{}, {}]"#,
        provider(&[("Issuance", PERSON), ("Revocation", SEAL)]),
        provider(&[("Revocation", COMMISSION)]),
    );
    let (head, _) = LIST.split_once(r#""TrustedEntitiesList""#).unwrap();
    let list = read(&format!("{head}{providers}}}}}")).unwrap();
    assert_eq!(list.may_state_status(&issuer, &signer, NOW), Ok(true));
    let other = der(COMMISSION);
    assert_eq!(list.may_state_status(&issuer, &other, NOW), Ok(false));
    assert_eq!(list.may_state_status(&signer, &signer, NOW), Ok(false));
    // A certificate for issuance alone does not state a status.
    assert_eq!(list.may_state_status(&issuer, &issuer, NOW), Ok(false));

    let trusted = |token: &Jws<'_>| {
        let header = token.protected_header();
        let chain = header.get("x5c").and_then(Value::as_array);
        let first = chain
            .and_then(|chain| chain.first())
            .and_then(Value::as_str);
        let signer = der(first.unwrap());
        list.may_state_status(&issuer, &signer, NOW) == Ok(true)
            && IssuerCertificate::read(header, &signer).is_ok_and(|certificate| {
                let key = certificate.key();
                certificate.is_valid_at(NOW) && key.is_some_and(|key| key.has_signed(token))
            })
    };
    // Both providers have the same name, so the digest of the certificate names the issuer.
    let name = url(&Sha256::digest(&issuer));
    let trust = Trust {
        algorithms: &["ES256"],
        credential_issuer: &name,
        issuer: &trusted,
        max_list_bytes: 1 << 10,
    };
    let freshness = Freshness {
        now: NOW,
        leeway: 0,
        max_age: 86_400,
        newest: None,
    };
    let token = StatusListToken::read(&status_list(SEAL), &trust).unwrap();
    for (index, status) in [(1, Status::Valid), (3, Status::Invalid)] {
        let claims = format!(
            r#"{{"status":{{"status_list":{{"idx":{index},"uri":"https://status.test/1"}}}}}}"#
        );
        let claims = json::read(&claims).unwrap();
        let reference = Reference::of(claims.as_object().unwrap(), &name).unwrap();
        let read = token.status(&reference.unwrap(), &freshness);
        assert_eq!(read, Ok(status));
    }
    // The key is that of the signer above, but no provider of this credential lists it.
    let refused = StatusListToken::read(&status_list(COMMISSION), &trust).unwrap_err();
    assert_eq!(refused, StatusError::Signature);
}

#[test]
fn each_profile_accepts_its_own_list_and_refuses_the_others() {
    // The names of annexes E and F, in place of those of annex D in `LIST`.
    for (profile, name, service) in [
        (ListProfile::Wallet, "WalletProvidersList", "WalletSolution"),
        (ListProfile::WrpAc, "WRPACProvidersList", "WRPAC"),
    ] {
        let own = LIST
            .replace("EUPIDProvidersList", &format!("EU{name}"))
            .replace("PIDProvidersList/StatusDetn", &format!("{name}/StatusDetn"))
            .replace("PIDProviders/schemerules", &format!("{name}/schemerules"))
            .replace("SvcType/PID/", &format!("SvcType/{service}/"));
        let list = read_as(&own, profile).unwrap();
        let issued = list.provider(&[1, 2, 3], ServiceType::Issuance, NOW);
        assert_eq!(issued, Ok(Some("Identity")), "{name}");
        // Each of the other profiles refuses it at the list type.
        for other in [ListProfile::Pid, ListProfile::Wallet, ListProfile::WrpAc] {
            if other != profile {
                let refused = read_as(&own, other).unwrap_err();
                assert_eq!(refused, TrustedListError::Field("LoTEType"), "{name}");
            }
        }
        // The services of annex D are not those of the other annexes.
        let pid_services = LIST.replace("EUPIDProvidersList", &format!("EU{name}"));
        let pid_services = pid_services
            .replace("PIDProvidersList/StatusDetn", &format!("{name}/StatusDetn"))
            .replace("PIDProviders/schemerules", &format!("{name}/schemerules"));
        let refused = read_as(&pid_services, profile).unwrap_err();
        assert_eq!(refused, TrustedListError::ServiceType, "{name}");
    }
    for other in [ListProfile::Wallet, ListProfile::WrpAc] {
        let refused = read_as(LIST, other).unwrap_err();
        assert_eq!(refused, TrustedListError::Field("LoTEType"));
    }
    let list = read_as(LIST, ListProfile::Pid).unwrap();
    assert_eq!(list.profile(), ListProfile::Pid);
}

/// Annex I has one service type, which is no issuance and no revocation.
#[test]
fn a_list_of_registrars_names_the_registrar_of_a_register() {
    let registrars = LIST
        .replace("EUPIDProvidersList", "EURegistrarsAndRegistersList")
        .replace(
            "PIDProvidersList/StatusDetn",
            "RegistrarsAndRegistersList/StatusDetn",
        )
        .replace(
            "PIDProviders/schemerules",
            "RegistrarsAndRegistersList/schemerules",
        )
        .replace("SvcType/PID/Issuance", "SvcType/Register")
        .replace("SvcType/PID/Revocation", "SvcType/Register");
    let list = read_as(&registrars, ListProfile::Registrar).unwrap();
    let found = list.provider(&[1, 2, 3], ServiceType::Register, NOW);
    assert_eq!(found, Ok(Some("Identity")));
    let issued = list.provider(&[1, 2, 3], ServiceType::Issuance, NOW);
    assert_eq!(issued, Ok(None));
    let refused = read_as(&registrars, ListProfile::Pid).unwrap_err();
    assert_eq!(refused, TrustedListError::Field("LoTEType"));
    // Issuance of another profile is no service of this one.
    let other = registrars.replace("SvcType/Register", "SvcType/PID/Issuance");
    let refused = read_as(&other, ListProfile::Registrar).unwrap_err();
    assert_eq!(refused, TrustedListError::ServiceType);
}

const NOTIFIED: &str = "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified";

/// `LIST` in the form of annex H, with both services notified since the date of issue.
fn pub_eaa_list() -> String {
    let status = format!(
        r#""ServiceStatus": "{NOTIFIED}", "StatusStartingTime": "2026-09-01T00:00:00Z",
      "ServiceDigitalIdentity""#
    );
    let list = LIST
        .replace("EUPIDProvidersList", "EUPubEAAProvidersList")
        .replace(
            "PIDProvidersList/StatusDetn",
            "PubEAAProvidersList/StatusDetn",
        )
        .replace(
            "PIDProviders/schemerules",
            "PubEAAProvidersList/schemerules",
        )
        .replace("SvcType/PID/", "SvcType/PubEAA/")
        .replace(r#""ServiceDigitalIdentity""#, &status);
    let (before, rest) = list.split_once(r#""PointersToOtherLoTE""#).unwrap();
    let (_, after) = rest.split_once(r#""ListIssueDateTime""#).unwrap();
    format!(
        r#"{before}"HistoricalInformationPeriod": 65535,
    "ListIssueDateTime"{after}"#
    )
}

#[test]
fn a_list_of_public_sector_providers_lists_a_certificate_while_it_is_notified() {
    let list = pub_eaa_list();
    let read = |payload: &str| read_as(payload, ListProfile::PubEaa);
    let issuance = |payload: &str| {
        let list = read(payload).unwrap();
        let found = list.provider(&[1, 2, 3], ServiceType::Issuance, NOW);
        found.unwrap().map(str::to_owned)
    };
    assert_eq!(issuance(&list).as_deref(), Some("Identity"));
    let both = read(&list).unwrap();
    assert_eq!(both.may_state_status(&[1, 2, 3], &[4, 5, 6], NOW), Ok(true));
    let withdrawn = list.replacen("SvcStatus/notified", "SvcStatus/withdrawn", 1);
    assert_eq!(issuance(&withdrawn), None);
    // A kept list lists a certificate from the start of its status, and not before.
    let start = r#""StatusStartingTime": "2026-09-01T00:00:00Z""#;
    let later = list.replacen(start, r#""StatusStartingTime": "2027-01-01T00:00:00Z""#, 1);
    let kept = read(&later).unwrap();
    let at = |time| kept.provider(&[1, 2, 3], ServiceType::Issuance, time);
    assert_eq!(at(NOW), Ok(None));
    let begun = UnixTime::from_micros(1_798_761_600_000_000);
    assert_eq!(at(begun), Ok(Some("Identity")));
    // The starting time is optional.
    let undated = list.replacen(&format!("{start},"), "", 1);
    assert_eq!(issuance(&undated).as_deref(), Some("Identity"));
    // Only the current status counts, and both services must be in force.
    let history = r#""ServiceHistory": [{"ServiceStatus": "NOTIFIED"}], "ServiceInformation""#;
    let past = withdrawn.replacen(
        r#""ServiceInformation""#,
        &history.replace("NOTIFIED", NOTIFIED),
        1,
    );
    assert_eq!(issuance(&past), None);
    let (first, second) = list.split_once("SvcType/PubEAA/Revocation").unwrap();
    let second = second.replacen("SvcStatus/notified", "SvcStatus/withdrawn", 1);
    let unrevocable = read(&format!("{first}SvcType/PubEAA/Revocation{second}")).unwrap();
    assert_eq!(
        unrevocable.may_state_status(&[1, 2, 3], &[4, 5, 6], NOW),
        Ok(false)
    );
    let certificate = r#""X509Certificates": [{"val": "AQID"}]"#;
    let by_name = list.replace(certificate, r#""X509SubjectNames": ["CN=Identity"]"#);
    assert_eq!(issuance(&by_name), None);
    let one_address = list.replace(
        r#",
      {"lang": "en", "uriValue": "https://lists.test/earlier"}"#,
        "",
    );
    assert_eq!(issuance(&one_address).as_deref(), Some("Identity"));
}

#[test]
fn a_list_of_public_sector_providers_keeps_the_rules_of_its_annex() {
    let list = pub_eaa_list();
    let refused = |payload: &str| read_as(payload, ListProfile::PubEaa).unwrap_err();
    let period = r#""HistoricalInformationPeriod": 65535"#;
    for other in [
        list.replace(period, r#""HistoricalInformationPeriod": 0"#),
        list.replace(&format!("{period},"), ""),
    ] {
        let field = TrustedListError::Field("HistoricalInformationPeriod");
        assert_eq!(refused(&other), field);
    }
    let pointing = list.replace(period, &format!(r#"{period}, "PointersToOtherLoTE": []"#));
    let field = TrustedListError::Field("PointersToOtherLoTE");
    assert_eq!(refused(&pointing), field);
    for other in [
        list.replacen("SvcStatus/notified", "SvcStatus/granted", 1),
        list.replacen(&format!(r#""ServiceStatus": "{NOTIFIED}", "#), "", 1),
    ] {
        assert_eq!(refused(&other), TrustedListError::ServiceStatus);
    }
    let misdated = list.replacen(
        "2026-09-01T00:00:00Z\",\n      \"ServiceDigital",
        "2026-09-01\",\n      \"ServiceDigital",
        1,
    );
    let field = TrustedListError::Field("StatusStartingTime");
    assert_eq!(refused(&misdated), field);
    let shapeless = list.replacen(
        r#""X509Certificates": [{"val": "AQID"}]"#,
        r#""X509Certificates": 1"#,
        1,
    );
    let field = TrustedListError::Field("X509Certificates");
    assert_eq!(refused(&shapeless), field);
}

const AUTHORITY: &str = "\
MIIBjjCCATOgAwIBAgIBATAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowPDELMAkGA1UE\
BhMCREUxGTAXBgNVBAoMEEFjY2VzcyBBdXRob3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTBZMBMGByqGSM49AgEG\
CCqGSM49AwEHA0IABAOQGyTFc5FHIFFfCcnpsa4qTKy3nzNBP53dHGyb+0XC47MMGNMyAYatvV3O/0sVpuXDkM6s\
Kx64V5hqy34j9hujJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0kA\
MEYCIQC5OBTkdyGzeUKg4lb2Uy7Vg4/xaoNp+KUecQC3cK9QgAIhAK47u/j0giUKd79u/3jqiuldHcRJywy/40ok\
sUhGGtL+\
";

const IMPOSTOR: &str = "\
MIIBjDCCATOgAwIBAgIBATAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowPDELMAkGA1UE\
BhMCREUxGTAXBgNVBAoMEEFjY2VzcyBBdXRob3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTBZMBMGByqGSM49AgEG\
CCqGSM49AwEHA0IABCcjwxtxHeDvDkTXMqcc5TWQDq/EbRGF5CIRcN76Veq9VZ1tol9KfzeymV1hTPoE/3jFZWgC\
XF9bQp6WvFpI+a6jJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0cA\
MEQCICETxhphEvotlikkLhYCkN7RD8IV375+jC2Iw0I/yOkpAiBdQO8SCAnE/gyjOGrgyKPEjj6nAloU9agoik23\
+o5KQg==\
";

const NO_SIGN: &str = "\
MIIBizCCATCgAwIBAgIBATAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowPDELMAkGA1UE\
BhMCREUxGTAXBgNVBAoMEEFjY2VzcyBBdXRob3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTBZMBMGByqGSM49AgEG\
CCqGSM49AwEHA0IABAOQGyTFc5FHIFFfCcnpsa4qTKy3nzNBP53dHGyb+0XC47MMGNMyAYatvV3O/0sVpuXDkM6s\
Kx64V5hqy34j9hujIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0kAMEYC\
IQDM7le/VX+JnVX1xqoKaOSb3Ng4QH8fxKxm8Jp3tXgjLQIhAOdbZ51p5NKdc7Hz+HdFvTbatQZgy324ng3EPLJW\
jEcQ\
";

const NO_CA: &str = "\
MIIBhzCCAS2gAwIBAgIBATAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowPDELMAkGA1UE\
BhMCREUxGTAXBgNVBAoMEEFjY2VzcyBBdXRob3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTBZMBMGByqGSM49AgEG\
CCqGSM49AwEHA0IABAOQGyTFc5FHIFFfCcnpsa4qTKy3nzNBP53dHGyb+0XC47MMGNMyAYatvV3O/0sVpuXDkM6s\
Kx64V5hqy34j9hujIDAeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0gAMEUCIH+O\
GieCWwqzvbtMf1z1yjcaxdJJY4tKNtSwc9WBD/5NAiEAySEeErQtshiVJDovAJsTYecOLc+67AbnZOeyiDXEXwM=\
";

const RENAMED: &str = "\
MIIBjDCCATKgAwIBAgIBATAKBggqhkjOPQQDAjA9MQswCQYDVQQGEwJERTEaMBgGA1UECgwRQW5vdGhlciBBdXRo\
b3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTAeFw0yNjAxMDEwMDAwMDBaFw0zMDAxMDEwMDAwMDBaMD0xCzAJBgNV\
BAYTAkRFMRowGAYDVQQKDBFBbm90aGVyIEF1dGhvcml0eTESMBAGA1UEAwwJQWNjZXNzIENBMFkwEwYHKoZIzj0C\
AQYIKoZIzj0DAQcDQgAEA5AbJMVzkUcgUV8JyemxripMrLefM0E/nd0cbJv7RcLjswwY0zIBhq29Xc7/SxWm5cOQ\
zqwrHrhXmGrLfiP2G6MjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwCgYIKoZIzj0EAwIDSAAw\
RQIhAKRC2aqVDpwFjpI0/M/b/jnFWWpm3WJCvF2AuZyyCwBuAiBeHsBXMsIm/QETeXWSnAWR0OgXG3OTA+95cv6s\
bzORlQ==\
";

const BIG_AUTHORITY: &str = "\
MIIBxzCCAU2gAwIBAgIBATAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowPDELMAkGA1UE\
BhMCREUxGTAXBgNVBAoMEEFjY2VzcyBBdXRob3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTB2MBAGByqGSM49AgEG\
BSuBBAAiA2IABP9ZtDz5En7o+/S26eJuRmkZTzzcH3F+h4wLKp5dADNQhb8faKlfNt5wGKqYOHDCSaDhm1Xc4QsK\
kZG3IfTWwz7IrRTa8TBg7AZfB8rUAsP7eoH9qwwQN0nmtzhrCuslVaMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNV\
HQ8BAf8EBAMCAgQwCgYIKoZIzj0EAwIDaAAwZQIxAOJDWDIcgADwW3oI+XgTQ7HR9zzqyZ6r6XabQWcOwu07CTob\
agmDXcEFEQBBhDztmwIwMfh2WOR2wxfnrgqFs/Qs7LmxC93jFgXrEX+amm8G01qr9vGwHh3Ay10hqtAEaVVd\
";

const OTHER_UNIT: &str = "\
MIIBuzCCAWGgAwIBAgIBATAKBggqhkjOPQQDAjBTMQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTEVMBMGA1UECwwMQW5vdGhlciBVbml0MRIwEAYDVQQDDAlBY2Nlc3MgQ0EwHhcNMjYwMTAxMDAwMDAwWhcN\
MzAwMTAxMDAwMDAwWjBTMQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhvcml0eTEVMBMGA1UECwwM\
QW5vdGhlciBVbml0MRIwEAYDVQQDDAlBY2Nlc3MgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQDkBskxXOR\
RyBRXwnJ6bGuKkyst58zQT+d3Rxsm/tFwuOzDBjTMgGGrb1dzv9LFablw5DOrCseuFeYast+I/YboyYwJDASBgNV\
HRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwICBDAKBggqhkjOPQQDAgNIADBFAiEApqkXXv1vNOPLG8ZkDb12\
UsiUmJ+d/1Zf19Vk2cSKSn8CIElA2s2+UpZh4vIglj+DhqH4tEFBYR2nBOTgVi4LTAvD\
";

const ACCESS: &str = "\
MIIBejCCASGgAwIBAgIBBzAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDkwMTAwMDAwMFoXDTI2MTAwMTAwMDAwMFowMDELMAkGA1UE\
BhMCREUxDTALBgNVBAoMBFNob3AxEjAQBgNVBAMMCXNob3AudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\
BIReXDH2FV2YmjfCHBZZPr4BVVb+EEBNiJpDUNiR5RUltRek9lfsRJWf9AfXvNv/EWBQ8lFdoycsPjA1g5D2Giij\
IDAeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0cAMEQCIGTmhY7ygjdGyDg+wP+Z\
TdhkLRNjDXw+amhh3t91M1CMAiA1cCOrlz8w+N8oX6VcowpmkMnvD9i3PnXOZSvjwzDIfA==\
";

const BELOW: &str = "\
MIIBfjCCASSgAwIBAgIBBzAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDkwMTAwMDAwMFoXDTI2MTAwMTAwMDAwMFowMDELMAkGA1UE\
BhMCREUxDTALBgNVBAoMBFNob3AxEjAQBgNVBAMMCXNob3AudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\
BIReXDH2FV2YmjfCHBZZPr4BVVb+EEBNiJpDUNiR5RUltRek9lfsRJWf9AfXvNv/EWBQ8lFdoycsPjA1g5D2Giij\
IzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0gAMEUCIQCwd3Bw4WVETQUJ\
FjHSkMKBVwW4/Pn9s2C5Je0FoiHQgQIgXrKHWI9cCwaUpxPBcfMvUivvovnpM8GelVrUYQo14Uc=\
";

const BIG_ACCESS: &str = "\
MIIBnDCCASGgAwIBAgIBBzAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDkwMTAwMDAwMFoXDTI2MTAwMTAwMDAwMFowMDELMAkGA1UE\
BhMCREUxDTALBgNVBAoMBFNob3AxEjAQBgNVBAMMCXNob3AudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\
BIReXDH2FV2YmjfCHBZZPr4BVVb+EEBNiJpDUNiR5RUltRek9lfsRJWf9AfXvNv/EWBQ8lFdoycsPjA1g5D2Giij\
IDAeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA2kAMGYCMQChy4LMuIBDQl1nnzrC\
S09JxoIVscYrn8p8PGtCUsSLfsFykaqfX6WWxVdbaD5N3oQCMQCOAxhGoedmfJi9R6o1Go/M/ZsoJS8oSLwM60Wz\
rh9FoxUja8zftyP7Uch/MVvr/TU=\
";

const ENDED: &str = "\
MIIBjTCCATOgAwIBAgIBATAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDEwMTAwMDAwMFoXDTI2MDkxNTAwMDAwMFowPDELMAkGA1UE\
BhMCREUxGTAXBgNVBAoMEEFjY2VzcyBBdXRob3JpdHkxEjAQBgNVBAMMCUFjY2VzcyBDQTBZMBMGByqGSM49AgEG\
CCqGSM49AwEHA0IABAOQGyTFc5FHIFFfCcnpsa4qTKy3nzNBP53dHGyb+0XC47MMGNMyAYatvV3O/0sVpuXDkM6s\
Kx64V5hqy34j9hujJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0gA\
MEUCIG2IdftIopm6AzsJDMbPR7MTaeMnGzdc5LopOZcJ6Yx4AiEAjL4Dc/7mGv+vG9KM32tK7nMu2dx0kW33z66B\
QfB/5bw=\
";

const PADDED: &str = "\
MIIBfDCCASGgAwIBAgIBBzAKBggqhkjOPQQDAjA8MQswCQYDVQQGEwJERTEZMBcGA1UECgwQQWNjZXNzIEF1dGhv\
cml0eTESMBAGA1UEAwwJQWNjZXNzIENBMB4XDTI2MDkwMTAwMDAwMFoXDTI2MTAwMTAwMDAwMFowMDELMAkGA1UE\
BhMCREUxDTALBgNVBAoMBFNob3AxEjAQBgNVBAMMCXNob3AudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\
BIReXDH2FV2YmjfCHBZZPr4BVVb+EEBNiJpDUNiR5RUltRek9lfsRJWf9AfXvNv/EWBQ8lFdoycsPjA1g5D2Giij\
IDAeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0kAMEYCIQDO5sW20OyeI3+Opukw\
vJQQwecs5sqqE9GjZzbe7IoiOAIhAJIIrMjV9V+P5r4HnQDEvkRDRy2haa0iYtxgyeXfO6mn\
";

/// `LIST` in the form of annex F, whose provider issues with this certificate.
fn access_list(authority: &str) -> TrustedList {
    let list = LIST
        .replace("EUPIDProvidersList", "EUWRPACProvidersList")
        .replace(
            "PIDProvidersList/StatusDetn",
            "WRPACProvidersList/StatusDetn",
        )
        .replace("PIDProviders/schemerules", "WRPACProvidersList/schemerules")
        .replace("SvcType/PID/", "SvcType/WRPAC/")
        .replace("AQID", authority);
    read_as(&list, ListProfile::WrpAc).unwrap()
}

#[test]
fn a_listed_authority_is_found_from_the_certificate_that_it_issued() {
    let access = der(ACCESS);
    let list = access_list(AUTHORITY);
    let find = |service, now| list.issuer_of(&access, service, now);
    assert_eq!(find(ServiceType::Issuance, NOW), Ok(Some("Identity")));
    assert_eq!(list.provider(&access, ServiceType::Issuance, NOW), Ok(None));
    assert_eq!(find(ServiceType::Revocation, NOW), Ok(None));
    // Here `r` and `s` each have a zero in front.
    let padded = list.issuer_of(&der(PADDED), ServiceType::Issuance, NOW);
    assert_eq!(padded, Ok(Some("Identity")));
    // The access certificate ends before the list does.
    let ended = UnixTime::from_micros(1_791_000_000_000_000);
    assert_eq!(find(ServiceType::Issuance, ended), Ok(None));
    assert_eq!(
        find(ServiceType::Issuance, UnixTime::from_micros(NEXT)),
        Err(TrustedListError::Expired)
    );
    let unread = list.issuer_of(&[1, 2, 3], ServiceType::Issuance, NOW);
    assert!(matches!(unread, Err(TrustedListError::Unreadable(_))));
}

#[test]
fn a_listed_authority_counts_from_the_start_of_its_status() {
    let list = pub_eaa_list().replace("AQID", AUTHORITY);
    let find = |list: &str| {
        let list = read_as(list, ListProfile::PubEaa).unwrap();
        let found = list.issuer_of(&der(ACCESS), ServiceType::Issuance, NOW);
        found.unwrap().map(str::to_owned)
    };
    assert_eq!(find(&list).as_deref(), Some("Identity"));
    let start = r#""StatusStartingTime": "2026-09-01T00:00:00Z""#;
    let later = list.replacen(start, r#""StatusStartingTime": "2027-01-01T00:00:00Z""#, 1);
    assert_eq!(find(&later), None);
}

#[test]
fn a_certificate_that_no_listed_authority_issued_has_no_provider() {
    let find = |authority: &str, certificate: &[u8]| {
        let list = access_list(authority);
        let found = list.issuer_of(certificate, ServiceType::Issuance, NOW);
        found.unwrap().map(str::to_owned)
    };
    for (name, authority, certificate) in [
        ("another key with the same name", IMPOSTOR, ACCESS),
        ("no right to sign certificates", NO_SIGN, ACCESS),
        ("no authority", NO_CA, ACCESS),
        ("the same key with another name", RENAMED, ACCESS),
        ("a name with another unit", OTHER_UNIT, ACCESS),
        ("an authority below the listed one", AUTHORITY, BELOW),
        ("a key on another curve", BIG_AUTHORITY, BIG_ACCESS),
        ("the authority itself", AUTHORITY, AUTHORITY),
        ("an authority whose period is over", ENDED, ACCESS),
    ] {
        assert_eq!(find(authority, &der(certificate)), None, "{name}");
    }
    let mut changed = der(ACCESS);
    let at = changed.windows(9).position(|part| part == b"shop.test");
    changed[at.unwrap()] = b'c';
    assert_eq!(find(AUTHORITY, &changed), None);
}

#[test]
fn a_pointer_to_a_list_of_another_profile_is_refused() {
    let wallet = LIST.replace(
        r#""LoTEQualifiers": [{"LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList"}]"#,
        r#""LoTEQualifiers": [{"LoTEType": "http://uri.etsi.org/19602/LoTEType/EUWalletProvidersList"}]"#,
    );
    let refused = read_as(&wallet, ListProfile::Pid).unwrap_err();
    assert_eq!(refused, TrustedListError::Field("PointersToOtherLoTE"));
}

/// `LIST` signed by the key of `D`, read under this profile.
fn read_as(payload: &str, profile: ListProfile) -> Result<TrustedList, TrustedListError> {
    let text = sign(&header(COMMISSION), payload, &D);
    TrustedList::read(&text, profile, &der(COMMISSION), NOW, None)
}

#[test]
fn a_list_over_the_size_limit_is_refused() {
    let text = "a".repeat(MAX_LIST_BYTES + 1);
    let refused = read_at(&text, NOW, None).unwrap_err();
    assert_eq!(refused, TrustedListError::TooLarge);
}

#[test]
fn a_malformed_list_is_refused() {
    let form = TrustedListError::Form(SdJwtError::Form);
    assert_eq!(read_at("list", NOW, None).unwrap_err(), form);
    assert_eq!(refusal("{"), form);
    // Readers differ on which of two equal names counts.
    let twice = changed(r#""SchemeTerritory": "EU","#, r#""a": 1, "a": 2,"#);
    assert_eq!(refusal(&twice), form);
    assert_eq!(refusal("{}"), TrustedListError::Field("LoTE"));
    let bare = refusal(r#"{"LoTE": {}}"#);
    assert_eq!(bare, TrustedListError::Field("ListAndSchemeInformation"));
}

#[test]
fn another_algorithm_or_a_critical_header_is_refused() {
    for (old, new, error) in [
        ("ES256", "ES384", SdJwtError::Algorithm),
        ("ES256", "none", SdJwtError::Algorithm),
        (r#""iat""#, r#""crit":["sigT"],"iat""#, SdJwtError::Critical),
    ] {
        let header = header(COMMISSION).replace(old, new);
        let refused = read_with_header(&header).unwrap_err();
        assert_eq!(refused, TrustedListError::Form(error), "{new}");
    }
}

#[test]
fn a_header_without_its_signing_time_or_with_a_refused_parameter_is_refused() {
    for (new, error) in [
        (r#""at""#, TrustedListError::SigningTime),
        (r#""iat":"now","at""#, TrustedListError::SigningTime),
        (r#""sigT":"x","iat""#, TrustedListError::Header("sigT")),
        (r#""x5t":"x","iat""#, TrustedListError::Header("x5t")),
        (r#""sigD":{},"iat""#, TrustedListError::Header("sigD")),
        (r#""b64":false,"iat""#, TrustedListError::Header("b64")),
    ] {
        let header = header(COMMISSION).replace(r#""iat""#, new);
        assert_eq!(read_with_header(&header).unwrap_err(), error, "{new}");
    }
}

#[test]
fn a_header_that_does_not_name_the_trusted_certificate_is_refused() {
    let other = read_with_header(&header(SEAL)).unwrap_err();
    let named = IssuerCertificateError::Other("x5t#S256");
    assert_eq!(other, TrustedListError::Signer(named));
    let none = read_with_header(r#"{"alg":"ES256","iat":1}"#).unwrap_err();
    let unnamed = IssuerCertificateError::Unnamed;
    assert_eq!(none, TrustedListError::Signer(unnamed));
}

#[test]
fn a_signer_with_another_kind_of_key_is_refused() {
    let text = sign(&header(CURVE), LIST, &D);
    let refused = TrustedList::read(&text, ListProfile::Pid, &der(CURVE), NOW, None).unwrap_err();
    assert_eq!(refused, TrustedListError::SignerKey);
}

#[test]
fn a_list_that_another_key_signed_is_refused() {
    let mut other = D;
    other[31] ^= 1;
    let text = sign(&header(COMMISSION), LIST, &other);
    let refused = read_at(&text, NOW, None).unwrap_err();
    assert_eq!(refused, TrustedListError::Signature);
}

#[test]
fn a_signer_of_another_country_or_operator_is_refused() {
    let other = changed(r#""Synthetic Commission""#, r#""Another Commission""#);
    assert_eq!(refusal(&other), TrustedListError::SignerSubject);

    // `SEAL` has the organisation that this list names, but its country is Germany.
    let german = changed("Synthetic Commission", "Synthetic Ages GmbH");
    let text = sign(&header(SEAL), &german, &D);
    let refused = TrustedList::read(&text, ListProfile::Pid, &der(SEAL), NOW, None).unwrap_err();
    assert_eq!(refused, TrustedListError::SignerSubject);
}

#[test]
fn a_signer_outside_its_period_is_refused() {
    let text = sign(&header(COMMISSION), LIST, &D);
    for seconds in [1_700_000_000, 1_900_000_000] {
        let now = UnixTime::from_micros(seconds * 1_000_000);
        let refused = read_at(&text, now, None).unwrap_err();
        assert_eq!(refused, TrustedListError::SignerPeriod);
    }
}

#[test]
fn each_scheme_field_of_the_pid_profile_is_checked() {
    let rules = "PIDProviders/schemerules/EU";
    let pointer = r#"[{"LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList"}]"#;
    let earlier = ",\n      {\"lang\": \"en\", \"uriValue\": \"https://lists.test/earlier\"}";
    let territory = r#""SchemeTerritory""#;
    let history = r#""HistoricalInformationPeriod": 0, "SchemeTerritory""#;
    let next = "2027-03-01T00:00:00Z";
    for (old, new, name) in [
        (
            r#"Identifier": 1"#,
            r#"Identifier": 2"#,
            "LoTEVersionIdentifier",
        ),
        ("LoTEType/EUPID", "LoTEType/EUWallet", "LoTEType"),
        (
            "StatusDetn/EU",
            "StatusDetn/DE",
            "StatusDeterminationApproach",
        ),
        (
            rules,
            "PIDProviders/schemerules/DE",
            "SchemeTypeCommunityRules",
        ),
        (
            r#"Territory": "EU""#,
            r#"Territory": "DE""#,
            "SchemeTerritory",
        ),
        (territory, history, "HistoricalInformationPeriod"),
        (earlier, "", "SchemeInformationURI"),
        (pointer, "[{}]", "PointersToOtherLoTE"),
        ("2026-09-01T00:00:00Z", "2026-09-01", "ListIssueDateTime"),
        (next, "2027-03-01T00:00:00+00:00", "NextUpdate"),
        // Before the date of issue.
        (next, "2026-08-31T23:59:59Z", "NextUpdate"),
        (r#""SchemeOperatorName""#, r#""Name""#, "SchemeOperatorName"),
        (r#""2027-03-01T00:00:00Z""#, "null", "NextUpdate"),
        (r#"Number": 7"#, r#"Number": 0"#, "LoTESequenceNumber"),
    ] {
        let refused = refusal(&changed(old, new));
        assert_eq!(refused, TrustedListError::Field(name), "{new}");
    }
}

#[test]
fn a_list_with_a_scheme_extension_is_refused() {
    let extension = r#""SchemeExtensions": [{"critical": true}], "SchemeTerritory""#;
    let refused = refusal(&changed(r#""SchemeTerritory""#, extension));
    assert_eq!(refused, TrustedListError::SchemeExtension);
}

#[test]
fn a_list_past_its_next_update_is_refused() {
    let text = sign(&header(COMMISSION), LIST, &D);
    assert!(read_at(&text, UnixTime::from_micros(NEXT - 1), None).is_ok());
    let refused = read_at(&text, UnixTime::from_micros(NEXT), None).unwrap_err();
    assert_eq!(refused, TrustedListError::Expired);

    // A list that is kept ends too.
    let list = read(LIST).unwrap();
    let (before, end) = (UnixTime::from_micros(NEXT - 1), UnixTime::from_micros(NEXT));
    let issuance = ServiceType::Issuance;
    let found = list.provider(&[1, 2, 3], issuance, before);
    assert_eq!(found, Ok(Some("Identity")));
    let kept = list.provider(&[1, 2, 3], issuance, end);
    assert_eq!(kept, Err(TrustedListError::Expired));
    let status = list.may_state_status(&[1, 2, 3], &[4, 5, 6], end);
    assert_eq!(status, Err(TrustedListError::Expired));
}

#[test]
fn a_next_update_more_than_six_months_after_issue_is_refused() {
    let late = changed("2027-03-01T00:00:00Z", "2027-03-01T00:00:01Z");
    assert_eq!(refusal(&late), TrustedListError::Field("NextUpdate"));

    // February has no 31st day, so six months after the end of August is its last day.
    let august = changed("2026-09-01T00:00:00Z", "2026-08-31T12:00:00Z");
    let last = august.replace("2027-03-01T00:00:00Z", "2027-02-28T12:00:00Z");
    assert!(read(&last).is_ok());
    let after = august.replace("2027-03-01T00:00:00Z", "2027-02-28T12:00:01Z");
    assert_eq!(refusal(&after), TrustedListError::Field("NextUpdate"));
}

#[test]
fn a_sequence_number_below_the_last_accepted_is_refused() {
    let text = sign(&header(COMMISSION), LIST, &D);
    assert!(read_at(&text, NOW, Some(7)).is_ok());
    let refused = read_at(&text, NOW, Some(8)).unwrap_err();
    let below = TrustedListError::Sequence {
        stated: 7,
        least: 8,
    };
    assert_eq!(refused, below);
}

#[test]
fn a_service_of_another_type_or_with_a_status_is_refused() {
    let stated = "\"ServiceTypeIdentifier\": \"http://uri.etsi.org/19602/SvcType/PID/Issuance\",";
    let wallet = stated.replace("/PID/", "/WalletSolution/");
    let status = format!(r#"{stated} "ServiceStatus": "urn:test:granted","#);
    let start = format!(r#"{stated} "StatusStartingTime": "2026-09-01T00:00:00Z","#);
    for (new, error) in [
        ("", TrustedListError::ServiceType),
        (&wallet, TrustedListError::ServiceType),
        (&status, TrustedListError::ServiceStatus),
        (&start, TrustedListError::ServiceStatus),
    ] {
        assert_eq!(refusal(&changed(stated, new)), error, "{new}");
    }
}

#[test]
fn a_listed_certificate_that_is_not_base64_is_refused() {
    for new in [r#""val": "!""#, r#""val": """#, r#""der": "AQID""#] {
        let refused = refusal(&changed(r#""val": "AQID""#, new));
        assert_eq!(refused, TrustedListError::Certificate, "{new}");
    }
}

#[test]
fn a_provider_without_its_name_services_or_certificates_is_refused() {
    let services = r#""TrustedEntityServices""#;
    let information = r#""ServiceInformation""#;
    for (old, new, name) in [
        (
            r#""TrustedEntitiesList": ["#,
            r#""TrustedEntitiesList": 1, "Other": ["#,
            "TrustedEntitiesList",
        ),
        (r#""TEName""#, r#""Name""#, "TEName"),
        (services, r#""Services""#, "TrustedEntityServices"),
        (information, r#""Information""#, "ServiceInformation"),
        (r#"[{"val": "AQID"}]"#, "[]", "X509Certificates"),
    ] {
        let refused = refusal(&changed(old, new));
        assert_eq!(refused, TrustedListError::Field(name), "{new}");
    }
}
