// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Each test names one rule of the profile and checks it with exact values.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_atoauth::{
    ApplicationType, AuthorizationServer, BindingError, ClientAuthentication, ClientError,
    ClientId, ClientMetadata, CodeChallenge, CodeVerifier, Endpoints, IssuerError, JsonError,
    MAX_METADATA_BYTES, Origin, Path, PkceError, Scopes, ValueError, authorization_server_document,
    check_issuer, check_issuer_binding, protected_resource_document,
};
use purrack_atproto::Did;
use purrack_identity::{Identity, Network};

const CLIENT: &str = "https://app.test/client.json";

fn origin(text: &str) -> Origin {
    Origin::parse(text, Network::Development).expect("an origin")
}

/// The verifier and the challenge of RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn the_vector_of_rfc_7636_appendix_b_verifies() {
    let verifier = CodeVerifier::parse(VERIFIER).expect("a verifier");
    assert_eq!(verifier.challenge().as_str(), CHALLENGE);
    let kept = CodeChallenge::from_request(CHALLENGE, Some("S256")).expect("a challenge");
    assert_eq!(kept.verify(verifier), Ok(()));
    let other = "a".repeat(43);
    let other = CodeVerifier::parse(&other).expect("a verifier");
    assert_eq!(kept.verify(other), Err(PkceError::Mismatch));
}

#[test]
fn only_the_lengths_and_the_alphabet_of_rfc_7636_make_a_verifier() {
    for length in [42, 129] {
        let text = "a".repeat(length);
        assert_eq!(CodeVerifier::parse(&text).err(), Some(PkceError::Verifier));
    }
    for length in [43, 128] {
        assert!(CodeVerifier::parse(&"~".repeat(length)).is_ok());
    }
    let plus = format!("{}+", "a".repeat(43));
    assert_eq!(CodeVerifier::parse(&plus).err(), Some(PkceError::Verifier));
}

#[test]
fn a_request_without_s256_or_without_a_digest_is_refused() {
    for method in [None, Some("plain"), Some("s256")] {
        assert_eq!(
            CodeChallenge::from_request(CHALLENGE, method),
            Err(PkceError::Method)
        );
    }
    let padded = format!("{CHALLENGE}=");
    let other_alphabet = CHALLENGE.replace('-', "+");
    // The last character holds two bits that no digest uses. They must be zero.
    let not_canonical = CHALLENGE.replace("w-cM", "w-cN");
    assert_ne!(not_canonical, CHALLENGE);
    assert_eq!(
        CodeChallenge::from_request(&not_canonical, Some("S256")),
        Err(PkceError::Challenge)
    );
    let short = CHALLENGE.trim_end_matches('M');
    for text in [short, &padded, &other_alphabet] {
        assert_eq!(
            CodeChallenge::from_request(text, Some("S256")),
            Err(PkceError::Challenge)
        );
    }
}

#[test]
fn an_origin_has_one_spelling_and_uses_https() {
    for text in [
        "http://pds.test",
        "https://pds.test/",
        "https://PDS.test",
        "https://pds.test:443",
        "https://pds.test/path",
        "https://user@pds.test",
        "https://127.0.0.1",
    ] {
        assert_eq!(
            Origin::parse(text, Network::Development),
            Err(ValueError::Origin),
            "{text}"
        );
    }
    let port = "https://pds.test:8443";
    assert_eq!(origin(port).as_str(), port);
    for path in [
        "//other.test",
        "token",
        "/a/../token",
        "/./token",
        "/token?x=1",
        "/token#x",
        "/%2e%2e/token",
    ] {
        assert_eq!(Path::new(path), Err(ValueError::Path), "{path}");
    }
    assert_eq!(
        Scopes::new(["transition:generic"]),
        Err(ValueError::MissingAtproto)
    );
}

#[test]
fn the_resource_document_names_one_issuer_and_the_scopes() {
    let scopes = Scopes::new(["atproto", "transition:generic"]).expect("scopes");
    let document = protected_resource_document(
        &origin("https://pds.test"),
        &origin("https://as.test"),
        &scopes,
    );
    assert_eq!(
        document,
        concat!(
            r#"{"resource":"https://pds.test","#,
            r#""authorization_servers":["https://as.test"],"#,
            r#""scopes_supported":["atproto","transition:generic"],"#,
            r#""bearer_methods_supported":["header"]}"#,
        )
    );
}

#[test]
fn the_server_document_states_the_profile_under_its_issuer() {
    let path = |text| Path::new(text).expect("a path");
    let [authorize, token, par, revoke] = [
        path("/oauth/authorize"),
        path("/oauth/token"),
        path("/oauth/par"),
        path("/oauth/revoke"),
    ];
    let issuer = origin("https://as.test");
    let scopes = Scopes::new(["atproto"]).expect("scopes");
    let document = authorization_server_document(&AuthorizationServer {
        issuer: &issuer,
        endpoints: Endpoints {
            authorization: &authorize,
            token: &token,
            pushed_authorization_request: &par,
            revocation: &revoke,
        },
        scopes: &scopes,
    });
    assert_eq!(
        document,
        concat!(
            r#"{"issuer":"https://as.test","#,
            r#""authorization_endpoint":"https://as.test/oauth/authorize","#,
            r#""token_endpoint":"https://as.test/oauth/token","#,
            r#""pushed_authorization_request_endpoint":"https://as.test/oauth/par","#,
            r#""revocation_endpoint":"https://as.test/oauth/revoke","#,
            r#""revocation_endpoint_auth_methods_supported":["none","private_key_jwt"],"#,
            r#""revocation_endpoint_auth_signing_alg_values_supported":["ES256"],"#,
            r#""scopes_supported":["atproto"],"#,
            r#""response_types_supported":["code"],"#,
            r#""grant_types_supported":["authorization_code","refresh_token"],"#,
            r#""code_challenge_methods_supported":["S256"],"#,
            r#""token_endpoint_auth_methods_supported":["none","private_key_jwt"],"#,
            r#""token_endpoint_auth_signing_alg_values_supported":["ES256"],"#,
            r#""dpop_signing_alg_values_supported":["ES256"],"#,
            r#""authorization_response_iss_parameter_supported":true,"#,
            r#""require_pushed_authorization_requests":true,"#,
            r#""client_id_metadata_document_supported":true}"#,
        )
    );
    assert_eq!(check_issuer(document.as_bytes(), &issuer), Ok(()));
}

#[test]
fn metadata_of_another_issuer_is_refused() {
    let asked = origin("https://as.test");
    for document in [
        r#"{"issuer":"https://other.test"}"#,
        r#"{"issuer":"https://as.test/"}"#,
        r"{}",
    ] {
        assert_eq!(
            check_issuer(document.as_bytes(), &asked),
            Err(IssuerError::OtherIssuer),
            "{document}"
        );
    }
    let repeated = r#"{"issuer":"https://as.test","issuer":"https://as.test"}"#;
    assert_eq!(
        check_issuer(repeated.as_bytes(), &asked),
        Err(IssuerError::Document(JsonError::NotAnObject))
    );
    let long = vec![b' '; MAX_METADATA_BYTES + 1];
    assert_eq!(
        check_issuer(&long, &asked),
        Err(IssuerError::Document(JsonError::TooLong))
    );
}

/// An account whose DID document names `server` as its personal data server.
fn account(server: &str) -> Identity {
    let did = Did::new("did:web:cat.test").expect("a DID");
    let document = format!(
        r##"{{"id":"did:web:cat.test","service":[{{"id":"#atproto_pds",
            "type":"AtprotoPersonalDataServer","serviceEndpoint":"{server}"}}]}}"##
    );
    Identity::from_document(&did, &document, Network::Development).expect("a document")
}

#[test]
fn the_issuer_of_an_account_is_the_one_that_its_server_names() {
    let identity = account("https://pds.test");
    let issuer = origin("https://as.test");
    let check = |resource: &str, servers: &str| {
        let metadata =
            format!(r#"{{"resource":"{resource}","authorization_servers":[{servers}]}}"#);
        check_issuer_binding(&identity, metadata.as_bytes(), &issuer)
    };
    let own = "https://pds.test";
    assert_eq!(check(own, r#""https://as.test""#), Ok(()));
    assert_eq!(
        check(own, r#""https://other.test""#),
        Err(BindingError::OtherIssuer)
    );
    assert_eq!(
        check(own, r#""https://as.test","https://other.test""#),
        Err(BindingError::OtherIssuer)
    );
    assert_eq!(
        check("https://other.test", r#""https://as.test""#),
        Err(BindingError::OtherResource)
    );
    assert_eq!(
        check_issuer_binding(&account("http://pds.test"), b"{}", &issuer),
        Err(BindingError::InsecureHost)
    );
    assert_eq!(
        check_issuer_binding(&account("nowhere"), b"{}", &issuer),
        Err(BindingError::NoHost)
    );
}

/// A public web client, with `member` replaced by `value`, or removed if `value` is empty.
fn document(member: &str, value: &str) -> String {
    let mut members = vec![
        ("client_id", r#""https://app.test/client.json""#),
        ("grant_types", r#"["authorization_code","refresh_token"]"#),
        ("response_types", r#"["code"]"#),
        ("redirect_uris", r#"["https://app.test/callback"]"#),
        ("scope", r#""atproto transition:generic""#),
        ("token_endpoint_auth_method", r#""none""#),
        ("dpop_bound_access_tokens", "true"),
    ];
    members.retain(|(name, _)| *name != member);
    if !value.is_empty() {
        members.push((member, value));
    }
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!(r#""{name}":{value}"#))
        .collect();
    format!("{{{}}}", members.join(","))
}

fn read(document: &str) -> Result<ClientMetadata, ClientError> {
    let id = ClientId::parse(CLIENT, Network::Development)?;
    ClientMetadata::parse(document.as_bytes(), &id)
}

#[test]
fn a_redirect_is_registered_only_byte_for_byte() {
    let client = read(&document("", "")).expect("metadata");
    assert!(client.uses_refresh_tokens());
    assert_eq!(client.application_type(), ApplicationType::Web);
    assert_eq!(client.check_redirect("https://app.test/callback"), Ok(()));
    for other in [
        "https://app.test/callback/",
        "https://app.test/callback?x=1",
        "https://app.test/call",
        "https://APP.test/callback",
        "https://*.test/callback",
    ] {
        assert_eq!(
            client.check_redirect(other),
            Err(ClientError::UnregisteredRedirect),
            "{other}"
        );
    }
}

#[test]
fn a_client_identifier_is_https_without_a_port() {
    for text in [
        "http://app.test/client.json",
        "http://localhost",
        "https://app.test:443/client.json",
        "https://app.test:8443/client.json",
        "https://user@app.test/client.json",
        "https://app.test/client.json#part",
        "https://10.0.0.1/client.json",
        "https://app.test",
        "https://app.test?x=/",
        "https://app.test/a/../client.json",
        "https://app.test/./client.json",
        "https://app.test/a/%2e%2E/client.json",
        "https://app.test/a/.%2e/client.json",
    ] {
        assert_eq!(
            ClientId::parse(text, Network::Development),
            Err(ClientError::ClientId),
            "{text}"
        );
    }
    assert_eq!(
        ClientId::parse(CLIENT, Network::Public),
        Err(ClientError::ClientId),
        "the public network does not admit .test"
    );
}

#[test]
fn a_document_that_names_another_identifier_than_its_address_is_refused() {
    let other = document("client_id", r#""https://app.test/other.json""#);
    assert_eq!(read(&other), Err(ClientError::OtherClientId));
}

#[test]
fn a_redirect_outside_the_admitted_forms_is_refused() {
    for uri in [
        "http://app.test/callback",
        "http://127.0.0.1/callback",
        "test.app:/callback",
        "https://app.test/callback#part",
        "https://app.test:443/callback",
    ] {
        let uris = format!(r#"["{uri}"]"#);
        assert_eq!(
            read(&document("redirect_uris", &uris)),
            Err(ClientError::RedirectUri),
            "{uri}"
        );
    }
    let one_of_two = r#"["https://app.test/callback","http://app.test/callback"]"#;
    assert_eq!(
        read(&document("redirect_uris", one_of_two)),
        Err(ClientError::RedirectUri)
    );
    let elsewhere = document("redirect_uris", r#"["https://other.test/callback"]"#);
    assert!(read(&elsewhere).is_ok(), "a web client");
    let native = elsewhere.replacen('{', r#"{"application_type":"native","#, 1);
    assert_eq!(read(&native), Err(ClientError::RedirectUri));
    let port = document("redirect_uris", r#"["https://app.test:8443/callback"]"#);
    assert!(read(&port).is_ok(), "a port that is not the default one");
}

#[test]
fn a_native_client_may_use_the_scheme_of_its_reversed_host() {
    let read_native = |uri: &str| {
        let document = document("redirect_uris", &format!(r#"["{uri}"]"#));
        read(&document.replacen('{', r#"{"application_type":"native","#, 1))
    };
    let client = read_native("test.app:/callback").expect("a native client");
    assert_eq!(client.check_redirect("test.app:/callback"), Ok(()));
    assert!(read_native("https://app.test/callback").is_ok());
    for uri in [
        "https://app.test:8443/callback",
        "test.app://callback",
        "test.app:callback",
        "test.app.other:/callback",
        "app.test:/callback",
        "test:/callback",
        "test.app:/callback#part",
        "http://127.0.0.1/callback",
    ] {
        assert_eq!(read_native(uri), Err(ClientError::RedirectUri), "{uri}");
    }
}

#[test]
fn a_link_for_people_may_have_a_fragment_and_the_link_to_the_application_may_be_http() {
    for (member, value) in [
        ("client_uri", r#""http://app.test/""#),
        ("client_uri", r#""https://APP.test:8443/about#us""#),
        ("tos_uri", r#""https://app.test/legal#terms""#),
        ("policy_uri", r#""https://legal.other.test/legal#privacy""#),
        ("logo_uri", r#""https://my_cdn.app.test/logo.png""#),
    ] {
        assert!(read(&document(member, value)).is_ok(), "{member} {value}");
    }
}

#[test]
fn a_client_that_names_no_authentication_is_public() {
    let client = read(&document("token_endpoint_auth_method", "")).expect("a client");
    assert_eq!(client.authentication(), &ClientAuthentication::None);
}

#[test]
fn each_member_that_the_profile_needs_is_named_when_it_fails() {
    for (member, value) in [
        ("grant_types", r#"["implicit"]"#),
        ("response_types", ""),
        ("redirect_uris", "[]"),
        ("scope", r#""openid""#),
        ("dpop_bound_access_tokens", "false"),
        ("token_endpoint_auth_method", r#""client_secret_basic""#),
        ("token_endpoint_auth_signing_alg", r#""none""#),
        ("application_type", r#""service""#),
        ("client_uri", r#""https://other.test/""#),
        ("client_uri", r#""ftp://app.test/""#),
        ("client_uri", r#""https://app.test@other.test/""#),
        ("tos_uri", r#""http://app.test/terms""#),
        ("tos_uri", r#""https://app.test@other.test/""#),
        ("policy_uri", r#""http://app.test/policy""#),
        ("client_secret", r#""s1""#),
        ("client_secret_expires_at", "0"),
        ("logo_uri", r#""http://app.test/logo.png""#),
    ] {
        assert_eq!(
            read(&document(member, value)),
            Err(ClientError::Member(member)),
            "{member} {value}"
        );
    }
}

#[test]
fn a_confidential_client_has_es256_and_one_source_of_keys() {
    let client = |extra: &str| {
        let base = document("token_endpoint_auth_method", r#""private_key_jwt""#);
        read(&base.replacen('{', &format!("{{{extra}"), 1))
    };
    let es256 = r#""token_endpoint_auth_signing_alg":"ES256","#;
    let set = r#""jwks":{"keys":[{"kty":"EC"}]},"#;
    let address = r#""jwks_uri":"https://app.test/jwks.json","#;
    assert!(client(&format!("{es256}{set}")).is_ok());
    assert!(client(&format!("{es256}{address}")).is_ok());
    for keys in [String::new(), format!("{set}{address}")] {
        assert_eq!(
            client(&format!("{es256}{keys}")),
            Err(ClientError::Member("jwks"))
        );
    }
    for address in ["http://app.test/jwks.json", "https://10.0.0.1/jwks.json"] {
        assert_eq!(
            client(&format!(r#""jwks_uri":"{address}","#)),
            Err(ClientError::Member("jwks_uri")),
            "{address}"
        );
    }
    assert!(client(set).is_ok(), "the algorithm is optional");
    assert_eq!(
        client(&format!("{}{set}", es256.replace("ES256", "RS256"))),
        Err(ClientError::Member("token_endpoint_auth_signing_alg"))
    );
}
