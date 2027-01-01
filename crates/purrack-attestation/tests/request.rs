// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A synthetic request of a wallet relying party, over both channels, and what a wallet refuses.
//!
//! OpenSSL 4.1.1 made the certificates below for synthetic subjects. They are valid from
//! 2026-01-01 00:00:00 to 2028-02-29 23:59:59. Except for `CURVE` their key is that of appendix
//! A.3 of RFC 7515.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

use purrack_attestation::{
    Excess, IssuerCertificateError, MAX_REQUEST_BYTES, PresentationRequest,
    RegistrationCertificate, RequestChannel, RequestError,
};
use purrack_exchange::UnixTime;
use purrack_sdjwt::{Es256SigningKey, SdJwtError, SigningKey};
use thin_rust_base64::{
    Whitespace, decode_to_slice, decoded_len, encode_url_to_slice, encoded_url_len,
};
use thin_rust_sha2::Sha256;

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

/// subject=C=DE,O=Synthetic Ages GmbH,CN=Signs certificates only. Its key usage is `keyCertSign`.
const SIGNS_CERTIFICATES: &str = "\
MIIBnDCCAUGgAwIBAgIBAzAKBggqhkjOPQQDAjBNMQswCQYDVQQGEwJERTEcMBoGA1UECgwTU3ludGhldGljIEFn\
ZXMgR21iSDEgMB4GA1UEAwwXU2lnbnMgY2VydGlmaWNhdGVzIG9ubHkwHhcNMjYwMTAxMDAwMDAwWhcNMjgwMjI5\
MjM1OTU5WjBNMQswCQYDVQQGEwJERTEcMBoGA1UECgwTU3ludGhldGljIEFnZXMgR21iSDEgMB4GA1UEAwwXU2ln\
bnMgY2VydGlmaWNhdGVzIG9ubHkwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR/zc4ncPbEXUGDy+5v20t7WAcz\
NXvp7xO6z248e9FURcfxRM0bvZt+hyzf7bnuufSzaV1uqQskrYpGIyiFiOWtoxIwEDAOBgNVHQ8BAf8EBAMCAgQw\
CgYIKoZIzj0EAwIDSQAwRgIhAKmFfpCsDSiZxamAbF3GNXY3Fs8EdL25EE0XBSE5gCbsAiEAgQpxIJkpIYkUdR28\
WAAvsCSqgmUtMtMkCCwcnN7pdbg=\
";

/// The private key of appendix A.3 of RFC 7515.
const D: [u8; 32] = [
    142, 155, 16, 158, 113, 144, 152, 191, 152, 4, 135, 223, 31, 93, 119, 233, 203, 41, 96, 110,
    190, 210, 38, 59, 95, 87, 194, 19, 223, 132, 244, 178,
];

/// 2026-09-21T14:13:20Z.
const NOW: UnixTime = UnixTime::from_micros(1_790_000_000_000_000);

const LINK: &str = r#"{
  "client_id": "CLIENT",
  "aud": "https://self-issued.me/v2",
  "iss": "https://ignored.test",
  "iat": 1790000000,
  "exp": 1790000300,
  "response_type": "vp_token",
  "response_mode": "direct_post.jwt",
  "response_uri": "https://shop.test/answer",
  "nonce": "n-0S6_WzA2Mj",
  "wallet_nonce": "qPmxiNFCR3QTm19POc8u",
  "dcql_query": {"credentials": [
    {"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]},
     "claims": [{"path": ["age_equal_or_over", "18"]}, {"path": ["family_name"]}]}
  ]}
}"#;

const BROWSER: &str = r#"{
  "client_id": "CLIENT",
  "expected_origins": ["https://other.test", "https://shop.test"],
  "response_type": "vp_token",
  "response_mode": "dc_api.jwt",
  "nonce": "n-0S6_WzA2Mj",
  "dcql_query": {"credentials": [
    {"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}}
  ]}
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

fn header(certificate: &str) -> String {
    format!(r#"{{"typ":"oauth-authz-req+jwt","alg":"ES256","x5c":["{certificate}"]}}"#)
}

/// The client identifier that names the certificate `text`.
fn client(text: &str) -> String {
    format!("x509_hash:{}", url(&Sha256::digest(&der(text))))
}

fn link(client_id: &str) -> RequestChannel<'_> {
    RequestChannel::Link {
        client_id,
        wallet_nonce: Some("qPmxiNFCR3QTm19POc8u"),
        wallet: None,
    }
}

const SHOP_ORIGIN: RequestChannel<'_> = RequestChannel::Browser {
    origin: "https://shop.test",
};

/// Read `payload`, signed with the certificate `certificate`, over a link.
fn read_from(certificate: &str, payload: &str) -> Result<PresentationRequest, RequestError> {
    let client = client(certificate);
    let text = sign(&header(certificate), &payload.replace("CLIENT", &client));
    PresentationRequest::read(&text, link(&client), NOW)
}

/// Why `payload` with `new` in the place of `old` is refused over `channel`.
fn refusal(payload: &str, old: &str, new: &str, channel: RequestChannel<'_>) -> RequestError {
    assert!(payload.contains(old), "{old}");
    let payload = payload.replacen(old, new, 1);
    let text = sign(&header(SHOP), &payload.replace("CLIENT", &client(SHOP)));
    PresentationRequest::read(&text, channel, NOW).unwrap_err()
}

#[test]
fn a_signed_request_is_compared_with_the_registration_of_its_sender() {
    let request = read_from(SHOP, LINK).unwrap();
    assert_eq!(request.access_certificate(), der(SHOP));
    // `SHOP` is also the provider of its own registration here.
    let registration =
        RegistrationCertificate::read(&registration_text(), &der(SHOP), NOW).unwrap();
    let access = request.access_certificate();
    assert_eq!(registration.check_requester(access), Ok(()));
    assert_eq!(
        registration.excess(request.credentials()),
        Ok(vec![Excess::Claim { query: 0, claim: 1 }])
    );
}

#[test]
fn a_request_over_the_browser_is_for_its_origin() {
    let text = sign(&header(SHOP), &BROWSER.replace("CLIENT", &client(SHOP)));
    let read = |channel| PresentationRequest::read(&text, channel, NOW).map(|_| ());
    assert_eq!(read(SHOP_ORIGIN), Ok(()));
    let elsewhere = RequestChannel::Browser {
        origin: "https://shop.test.evil",
    };
    let replayed = RequestError::Replayed("expected_origins");
    assert_eq!(read(elsewhere), Err(replayed));
    // The same request does not work as a link, and a link does not work in a browser.
    assert_eq!(
        read(link(&client(SHOP))),
        Err(RequestError::Replayed("aud"))
    );
    let linked = sign(&header(SHOP), &LINK.replace("CLIENT", &client(SHOP)));
    let linked = PresentationRequest::read(&linked, SHOP_ORIGIN, NOW);
    assert_eq!(linked.unwrap_err(), replayed);
    let aud = BROWSER.replacen('{', r#"{"aud": "https://self-issued.me/v2","#, 1);
    let aud = sign(&header(SHOP), &aud.replace("CLIENT", &client(SHOP)));
    assert!(PresentationRequest::read(&aud, SHOP_ORIGIN, NOW).is_ok());
    for (old, new, name) in [
        ("dc_api.jwt", "direct_post", "response_mode"),
        (
            "\"nonce\"",
            "\"aud\": \"https://wallet.test\", \"nonce\"",
            "aud",
        ),
        (
            "\"https://other.test\", \"https://shop.test\"",
            "",
            "expected_origins",
        ),
    ] {
        let found = refusal(BROWSER, old, new, SHOP_ORIGIN);
        assert_eq!(found, RequestError::Replayed(name), "{old}");
    }
}

#[test]
fn a_request_over_a_link_is_for_this_wallet_and_exchange() {
    let client = client(SHOP);
    let text = sign(&header(SHOP), &LINK.replace("CLIENT", &client));
    let read = |client_id, wallet_nonce, wallet| {
        let channel = RequestChannel::Link {
            client_id,
            wallet_nonce,
            wallet,
        };
        PresentationRequest::read(&text, channel, NOW).map(|_| ())
    };
    let sent = Some("qPmxiNFCR3QTm19POc8u");
    assert_eq!(read(&client, sent, None), Ok(()));
    let replayed = |name| Err(RequestError::Replayed(name));
    assert_eq!(read("x509_hash:other", sent, None), replayed("client_id"));
    assert_eq!(read(&client, Some("other"), None), replayed("wallet_nonce"));
    // A nonce that the wallet did not send is that of another exchange.
    assert_eq!(read(&client, None, None), replayed("wallet_nonce"));
    assert_eq!(
        read(&client, sent, Some("https://wallet.test")),
        replayed("aud")
    );

    let known = LINK.replace("\"https://self-issued.me/v2\"", "[\"https://wallet.test\"]");
    let known = sign(&header(SHOP), &known.replace("CLIENT", &client));
    let channel = RequestChannel::Link {
        client_id: &client,
        wallet_nonce: sent,
        wallet: Some("https://wallet.test"),
    };
    assert!(PresentationRequest::read(&known, channel, NOW).is_ok());
    // Without a mode the answer goes in the fragment of the address.
    let plain = LINK.replace("\"response_mode\"", "\"other\"");
    let plain = sign(&header(SHOP), &plain.replace("CLIENT", &client));
    assert!(PresentationRequest::read(&plain, link(&client), NOW).is_ok());
    for (old, new, name) in [
        ("\"aud\"", "\"other\"", "aud"),
        ("\"wallet_nonce\"", "\"other\"", "wallet_nonce"),
        ("direct_post.jwt", "dc_api", "response_mode"),
    ] {
        let found = refusal(LINK, old, new, link(&client));
        assert_eq!(found, RequestError::Replayed(name), "{old}");
    }
}

#[test]
fn a_request_that_the_access_certificate_did_not_sign_is_refused() {
    let client = client(SHOP);
    let payload = LINK.replace("CLIENT", &client);
    let with = |header: &str| {
        PresentationRequest::read(&sign(header, &payload), link(&client), NOW).unwrap_err()
    };
    let good = header(SHOP);
    assert_eq!(
        with(&good.replace("oauth-authz-req+jwt", "JWT")),
        RequestError::Header("typ")
    );
    assert_eq!(
        with(&good.replace("x5c", "x5d")),
        RequestError::Header("x5c")
    );
    let none = with(&good.replace("ES256", "none"));
    assert_eq!(none, RequestError::Form(SdJwtError::Algorithm));
    // Another certificate of the same key is not the one that the client identifier names.
    assert_eq!(with(&header(PERSON)), RequestError::Field("client_id"));
    let unread = with(&header("AQID"));
    assert!(matches!(
        unread,
        RequestError::Access(IssuerCertificateError::Unreadable(_))
    ));

    let text = sign(&good, &payload);
    let (message, _) = text.rsplit_once('.').unwrap();
    let other = sign(&good, "{}");
    let (_, signature) = other.rsplit_once('.').unwrap();
    let swapped = format!("{message}.{signature}");
    let found = PresentationRequest::read(&swapped, link(&client), NOW);
    assert_eq!(found.unwrap_err(), RequestError::Signature);
    let large = "a".repeat(MAX_REQUEST_BYTES + 1);
    let found = PresentationRequest::read(&large, link(&client), NOW);
    assert_eq!(found.unwrap_err(), RequestError::TooLarge);
}

#[test]
fn an_access_certificate_that_cannot_sign_a_request_is_refused() {
    let found = |certificate| read_from(certificate, LINK).map(|_| ());
    assert_eq!(found(PERSON), Ok(()));
    assert_eq!(found(CURVE), Err(RequestError::AccessKey));
    assert_eq!(found(SIGNS_CERTIFICATES), Err(RequestError::KeyUsage));
    let client = client(SHOP);
    let payload = LINK.replace("CLIENT", &client);
    let payload = payload.replace("1790000300", "1900000000");
    let text = sign(&header(SHOP), &payload);
    let later = UnixTime::from_micros(1_850_000_000_000_000);
    let found = PresentationRequest::read(&text, link(&client), later);
    assert_eq!(found.unwrap_err(), RequestError::AccessPeriod);
}

#[test]
fn a_request_outside_its_time_or_without_a_parameter_is_refused() {
    let client = client(SHOP);
    let expired = RequestError::Expired;
    let early = RequestError::NotYetValid;
    for (old, new, error) in [
        ("1790000300", "1790000000", expired),
        ("\"iat\": 1790000000", "\"iat\": 1790000001", early),
        ("\"iat\"", "\"nbf\": 1790000001, \"iat\"", early),
        ("1790000300", "\"1790000300\"", RequestError::Field("exp")),
        (
            "x509_hash",
            "x509_san_dns",
            RequestError::Field("client_id"),
        ),
        ("\"n-0S6_WzA2Mj\"", "\"\"", RequestError::Field("nonce")),
        ("n-0S6_WzA2Mj", "n 0", RequestError::Field("nonce")),
        (
            "\"nonce\"",
            "\"scope\": \"openid\", \"nonce\"",
            RequestError::Field("scope"),
        ),
        (
            "\"nonce\"",
            "\"request_uri\": \"https://a.test\", \"nonce\"",
            RequestError::Field("request_uri"),
        ),
        (
            "\"direct_post.jwt\"",
            "[\"dc_api\"]",
            RequestError::Field("response_mode"),
        ),
        (
            "\"credentials\"",
            "\"other\"",
            RequestError::Field("dcql_query"),
        ),
        (
            "\"nonce\"",
            "\"aud\": \"a\", \"nonce\"",
            RequestError::Form(SdJwtError::Form),
        ),
    ] {
        let payload = LINK.replace("CLIENT", &client);
        assert_eq!(refusal(&payload, old, new, link(&client)), error, "{old}");
    }
}

/// The registration certificate of `SHOP`, in compact form.
fn registration_text() -> String {
    let header = header(SHOP).replace("oauth-authz-req+jwt", "rc-wrp+jwt");
    let header = header.replacen('{', r#"{"iat":1788220800,"#, 1);
    sign(&header, REGISTRATION)
}

const REGISTRATION: &str = r#"{"sub": "VATDE-123456789", "iat": 1788220800,
    "entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
    "status": {"status_list": {"idx": 4, "uri": "https://provider.test/status/1"}},
    "credentials": [{"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]},
      "claim": [{"path": ["age_equal_or_over", "18"]}]}]}"#;

/// The request over a link, with `verifier_info` set to the JSON list `info`.
fn with_verifier_info(info: &str) -> Result<PresentationRequest, RequestError> {
    let client = client(SHOP);
    let payload =
        LINK.replace("CLIENT", &client)
            .replacen('{', &format!(r#"{{"verifier_info": {info},"#), 1);
    PresentationRequest::read(&sign(&header(SHOP), &payload), link(&client), NOW)
}

#[test]
fn a_registration_certificate_in_verifier_info_is_the_one_the_request_carries() {
    let compact = registration_text();
    // The registrar's element comes first, as a request that carries both does.
    let info = format!(
        r#"[{REGISTRAR},
            {{"format": "registration_cert", "data": "{}"}}]"#,
        url(compact.as_bytes())
    );
    let found = with_verifier_info(&info)
        .unwrap()
        .registration_certificate();
    assert_eq!(found, Ok(Some(compact)));
    let read = RegistrationCertificate::read(&found.unwrap().unwrap(), &der(SHOP), NOW);
    assert!(read.is_ok());
}

#[test]
fn a_request_without_a_registration_certificate_carries_none() {
    let plain = read_from(SHOP, LINK).unwrap();
    assert_eq!(plain.registration_certificate(), Ok(None));
    // Another format is not the registration of the relying party.
    let other = r#"[{"format": "registrar_dataset", "data": {"identifier": "VATDE-123456789"}}]"#;
    let other = with_verifier_info(other).unwrap();
    assert_eq!(other.registration_certificate(), Ok(None));
}

#[test]
fn verifier_info_that_does_not_carry_one_registration_certificate_is_refused() {
    let compact = url(registration_text().as_bytes());
    let refused = RequestError::Field("verifier_info");
    let found = |info: String| {
        with_verifier_info(&info)
            .unwrap()
            .registration_certificate()
    };
    for info in [
        "{}".to_owned(),
        "[]".to_owned(),
        "[1]".to_owned(),
        r#"[{"data": "x"}]"#.to_owned(),
        r#"[{"format": 7, "data": "x"}]"#.to_owned(),
        format!(
            r#"[{{"format": "registration_cert", "data": "{compact}", "credential_ids": ["pid"]}}]"#
        ),
        format!(
            r#"[{{"format": "registration_cert", "data": "{compact}"}},
                {{"format": "registration_cert", "data": "{compact}"}}]"#
        ),
        format!(r#"[{{"format": "registration_cert", "data": "{compact}+"}}]"#),
        format!(
            r#"[{{"format": "registration_cert", "data": "{}"}}]"#,
            url(&[0xff])
        ),
        r#"[{"format": "registration_cert", "data": 7}]"#.to_owned(),
    ] {
        assert_eq!(found(info.clone()), Err(refused), "{info}");
    }
}

/// A complete registrar-provided element of `verifier_info`.
const REGISTRAR: &str = r#"{"format": "registrar_dataset", "data": {
  "identifier": [{"type": "http://data.europa.eu/eudi/id/VATIN", "identifier": "DE123456789"}],
  "srvDescription": [{"lang": "en", "content": "Age check"}],
  "registryURI": "https://registrar.test/api",
  "intendedUseIdentifier": "use-1",
  "purpose": [{"lang": "en", "content": "Verify age"}],
  "policyURI": "https://shop.test/privacy"
}}"#;

#[test]
fn registrar_dataset_in_verifier_info_is_read_as_the_request_carries_it() {
    let request = with_verifier_info(&format!("[{REGISTRAR}]")).unwrap();
    let data = request.registrar_dataset().unwrap().unwrap();
    let identifiers = data.get("identifier").and_then(|v| v.as_array()).unwrap();
    assert_eq!(identifiers.len(), 1);
    assert_eq!(request.registration_certificate(), Ok(None));
    // A credential with its format and meta is accepted.
    let with_credential = REGISTRAR.replacen(
        "\"policyURI\"",
        "\"credential\": [{\"format\": \"dc+sd-jwt\", \"meta\": {}}], \"policyURI\"",
        1,
    );
    let request = with_verifier_info(&format!("[{with_credential}]")).unwrap();
    assert!(request.registrar_dataset().unwrap().is_some());
    assert_eq!(request.registration_certificate(), Ok(None));
    // A request with no registrar data carries none.
    let plain = read_from(SHOP, LINK).unwrap();
    assert_eq!(
        plain.registrar_dataset().map(|data| data.is_none()),
        Ok(true)
    );
}

#[test]
fn registrar_dataset_with_a_missing_or_refused_member_is_refused() {
    let refusal = |old: &str, new: &str| {
        let info = format!("[{}]", REGISTRAR.replacen(old, new, 1));
        with_verifier_info(&info)
            .unwrap()
            .registrar_dataset()
            .map(|_| ())
    };
    let cases = [
        (
            "\"identifier\": [{\"type\": \"http://data.europa.eu/eudi/id/VATIN\", \"identifier\": \"DE123456789\"}]",
            "\"identifier\": \"VATDE-123456789\"",
            "identifier",
        ),
        (
            "\"identifier\": [{\"type\": \"http://data.europa.eu/eudi/id/VATIN\", \"identifier\": \"DE123456789\"}]",
            "\"identifier\": [{\"type\": \"http://data.europa.eu/eudi/id/VATIN\"}]",
            "identifier",
        ),
        (
            "\"lang\": \"en\", \"content\": \"Verify age\"",
            "\"lang\": \"e1\", \"content\": \"Verify age\"",
            "purpose",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"intendedUseIdentifier\": \"use-1\", \"credential\": []",
            "credential",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"intendedUseIdentifier\": \"use-1\", \"credential\": [{\"format\": \"dc+sd-jwt\"}]",
            "credential",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"intendedUseIdentifier\": \"use-1\", \"credential\": [{\"meta\": {}}]",
            "credential",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"intendedUseIdentifier\": \"use-1\", \"credential\": [{\"format\": \"dc+sd-jwt\", \"meta\": null}]",
            "credential",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"intendedUseIdentifier\": \"use-1\", \"credential\": [{\"format\": \"dc+sd-jwt\", \"meta\": 7}]",
            "credential",
        ),
        (
            "\"identifier\": [{\"type\": \"http://data.europa.eu/eudi/id/VATIN\", \"identifier\": \"DE123456789\"}]",
            "\"identifier\": []",
            "identifier",
        ),
        (
            "\"content\": \"Verify age\"",
            "\"content\": \"\"",
            "purpose",
        ),
        (
            "\"registryURI\": \"https://registrar.test/api\"",
            "\"registryURI\": \"\"",
            "registryURI",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"other\": \"use-1\"",
            "intendedUseIdentifier",
        ),
        (
            "\"policyURI\": \"https://shop.test/privacy\"",
            "\"policyURI\": 1",
            "policyURI",
        ),
        (
            "[{\"lang\": \"en\", \"content\": \"Age check\"}]",
            "[]",
            "srvDescription",
        ),
        (
            "\"lang\": \"en\", \"content\": \"Verify age\"",
            "\"lang\": \"eng\", \"content\": \"Verify age\"",
            "purpose",
        ),
        (
            "\"content\": \"Verify age\"",
            "\"text\": \"Verify age\"",
            "purpose",
        ),
        (
            "\"intendedUseIdentifier\": \"use-1\"",
            "\"intendedUseIdentifier\": \"use-1\", \"credential\": {}",
            "credential",
        ),
    ];
    for (old, new, name) in cases {
        assert_eq!(refusal(old, new), Err(RequestError::Field(name)), "{new}");
    }
}

#[test]
fn registrar_element_that_is_refused_as_a_whole() {
    // The element that names credentials, or a second one, or empty data, is refused as a whole.
    let with_ids = REGISTRAR.replacen(
        "\"format\": \"registrar_dataset\"",
        "\"format\": \"registrar_dataset\", \"credential_ids\": [\"pid\"]",
        1,
    );
    for info in [
        format!("[{with_ids}]"),
        format!("[{REGISTRAR}, {REGISTRAR}]"),
        r#"[{"format": "registrar_dataset", "data": {}}]"#.to_owned(),
    ] {
        let found = with_verifier_info(&info)
            .unwrap()
            .registrar_dataset()
            .map(|_| ());
        assert_eq!(found, Err(RequestError::Field("verifier_info")), "{info}");
    }
}
