// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Logins through the client, over recorded exchanges of a synthetic pod and provider.
//!
//! The proofs in the files were made by another program. Their signatures are the
//! SHA-512 of the signed text and not of P-256, so these tests show which text is
//! signed, and not that a server accepts it.

use std::cell::Cell;

use purrack_exchange::{Clock, Entropy, Unavailable, UnixTime};
use purrack_oidc::{
    Application, Expected, FlowError, Grant, Login, ProofKey, PublicKey, SignError, TokenError,
    TokenRules, Tokens,
};
use purrack_solid::{Client, LoginError, ReadError, Session};
use purrack_testkit::Replay;
use thin_rust_sha2::Sha512;

const NOTE: &str = "https://pod.test/private/note";

/// The public key of the examples of RFC 9449.
const X: [u8; 32] = [
    151, 203, 69, 174, 28, 126, 223, 139, 85, 222, 20, 72, 9, 16, 216, 247, 48, 164, 14, 90, 65,
    132, 94, 54, 81, 5, 31, 89, 80, 22, 4, 91,
];
const Y: [u8; 32] = [
    245, 81, 56, 141, 255, 206, 147, 250, 58, 227, 54, 211, 78, 87, 46, 52, 150, 163, 30, 107, 122,
    191, 212, 195, 86, 181, 52, 9, 219, 198, 68, 48,
];

struct Key;

impl ProofKey for Key {
    fn public_key(&self) -> PublicKey {
        PublicKey { x: X, y: Y }
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError> {
        Ok(Sha512::digest(message))
    }
}

/// The time 1500, and bytes that count up from 1 with each draw.
#[derive(Default)]
struct Host(Cell<u8>);

impl Clock for Host {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(1_500_000_000))
    }
}

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        self.0.set(self.0.get() + 1);
        out.fill(self.0.get());
        Ok(())
    }
}

fn draws_after(count: u8) -> Host {
    Host(Cell::new(count))
}

#[test]
fn a_login_ends_in_an_authenticated_read_and_the_token_stays_with_its_origin() {
    let replay = Replay::from_json(include_str!("pod/login-code.json")).expect("exchanges");
    let client = Client::new(&replay);
    let profile = client
        .profile("https://pod.test/card#me")
        .expect("a profile");
    let provider = client
        .provider(&profile.oidc_issuers[0])
        .expect("a provider");

    let application = Application {
        id: "https://app.test/id",
        secret: None,
    };
    let host = Host::default();
    let back = "https://app.test/back";
    let login = Login::start(&provider, application, back, false, &host).expect("a login");
    let state = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    let came_back = format!("{back}?code=c1&state={state}&iss=https%3A%2F%2Flogin.test%2F");
    let grant = login.finish(&came_back).expect("a code");

    // The provider first refuses the proof, since it needs its nonce.
    let tokens = client.tokens(&provider, application, &grant, &Key, &host);
    let tokens = tokens.expect("the tokens");
    let expected = Expected {
        rules: TokenRules::SolidOidc,
        issuer: provider.issuer(),
        client_id: application.id,
        key: &Key.public_key(),
        nonce: Some(login.nonce()),
        now: host.now().expect("a time"),
    };
    let token = client.identify(&tokens, &expected).expect("an ID token");
    assert_eq!(token.webid(), "https://pod.test/card#me");

    let session = Session::new(&replay, &tokens, Key, draws_after(5));
    let session = session
        .allow("https://POD.test:443/any")
        .expect("an origin");
    let client = Client::new(session);
    // The server refuses the first proof for its nonce, and gives a new one with the answer.
    let note = client.get(&format!("{NOTE}?v=1")).expect("the note");
    assert_eq!(note.body(), b"private");
    // A refusal for another reason is not tried again.
    assert!(matches!(
        client.get(NOTE),
        Err(ReadError::Status(response)) if response.status().code() == 403
    ));
    // The recorded request to another origin has no token.
    let other = client.get("https://other.test/").expect("another server");
    assert_eq!(other.body(), b"other");
    drop(client);
    assert_eq!(replay.finish(), Ok(()));
}

#[test]
fn an_agent_logs_in_with_its_secret_and_reads() {
    let replay = Replay::from_json(include_str!("pod/login-agent.json")).expect("exchanges");
    let client = Client::new(&replay);
    let profile = client.profile("https://pod.test/agent#me");
    let issuer = profile.expect("a profile").oidc_issuers.remove(0);
    let provider = client.provider(&issuer).expect("a provider");
    let application = Application {
        id: "agent",
        secret: Some("s1"),
    };
    let grant = Grant::agent(&provider).expect("a grant");
    let host = Host::default();
    let tokens = client.tokens(&provider, application, &grant, &Key, &host);
    let tokens = tokens.expect("the tokens");
    let session = Session::new(&replay, &tokens, Key, draws_after(1));
    let session = session.allow(NOTE).expect("an origin");
    assert!(!format!("{session:?}").contains("a2"));
    let note = Client::new(session).get(NOTE).expect("the note");
    assert_eq!(note.body(), b"private");
    assert_eq!(replay.finish(), Ok(()));
}

#[test]
fn a_token_is_refused_if_the_profile_lists_another_issuer() {
    let file = include_str!("pod/login-code.json");
    let other = file.replace(
        "oidcIssuer> <https://login.test/>",
        "oidcIssuer> <https://b.test/>",
    );
    assert_ne!(file, other);
    let replay = Replay::from_json(&other).expect("exchanges");
    let client = Client::new(&replay);
    let provider = client.provider("https://login.test/").expect("a provider");
    let application = Application {
        id: "https://app.test/id",
        secret: None,
    };
    let host = Host::default();
    let back = "https://app.test/back";
    let login = Login::start(&provider, application, back, false, &host).expect("a login");
    let state = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    let came_back = format!("{back}?code=c1&state={state}&iss=https%3A%2F%2Flogin.test%2F");
    let grant = login.finish(&came_back).expect("a code");
    let tokens = client.tokens(&provider, application, &grant, &Key, &host);
    let expected = Expected {
        rules: TokenRules::SolidOidc,
        issuer: provider.issuer(),
        client_id: application.id,
        key: &Key.public_key(),
        nonce: Some(login.nonce()),
        now: host.now().expect("a time"),
    };
    let refused = client.identify(&tokens.expect("the tokens"), &expected);
    assert!(matches!(
        refused,
        Err(LoginError::Token(TokenError::Issuer))
    ));
}

#[test]
fn a_token_from_another_address_is_refused() {
    let replay = Replay::from_json(include_str!("pod/login-redirect.json")).expect("exchanges");
    let client = Client::new(&replay);
    let provider = client.provider("https://login.test/").expect("a provider");
    let application = Application {
        id: "agent",
        secret: Some("s1"),
    };
    let grant = Grant::agent(&provider).expect("a grant");
    let refused = client.tokens(&provider, application, &grant, &Key, &Host::default());
    assert!(matches!(
        refused,
        Err(LoginError::Flow(FlowError::Redirected))
    ));
}

#[test]
fn an_issuer_with_a_password_is_not_shown_in_an_error() {
    let replay = Replay::from_json(r#"{"exchanges": []}"#).expect("exchanges");
    let client = Client::new(&replay);
    let refused = client.provider("https://user:hunter2@login.test/");
    let shown = format!("{refused:?}");
    // The transport rule refuses an issuer with userinfo, as it refuses plain HTTP.
    assert!(matches!(
        refused,
        Err(LoginError::Read(ReadError::NotHttps { .. }))
    ));
    assert!(!shown.contains("hunter2"), "{shown}");
}

#[test]
fn a_nonce_that_a_proof_cannot_carry_is_not_kept_for_later_requests() {
    // The first answer gives two values, which a proof cannot carry. The next proof has none.
    let replay = Replay::from_json(include_str!("pod/login-nonce.json")).expect("exchanges");
    let tokens = Tokens::read(true, r#"{"access_token":"a2","token_type":"DPoP"}"#);
    let session = Session::new(&replay, &tokens.expect("a token"), Key, draws_after(1));
    let session = session.allow(NOTE).expect("an origin");
    let client = Client::new(session);
    assert_eq!(client.get(NOTE).expect("the first").body(), b"first");
    assert_eq!(client.get(NOTE).expect("the second").body(), b"second");
    drop(client);
    assert_eq!(replay.finish(), Ok(()));
}

#[test]
fn metadata_from_another_address_is_refused() {
    let file = include_str!("pod/login-metadata-redirect.json");
    let replay = Replay::from_json(file).expect("exchanges");
    let refused = Client::new(&replay).provider("https://login.test/");
    assert!(matches!(
        refused,
        Err(LoginError::Flow(FlowError::Redirected))
    ));
}

#[test]
fn a_session_authenticates_no_origin_of_plain_http() {
    let replay = Replay::from_json(r#"{"exchanges": []}"#).expect("exchanges");
    let tokens = Tokens::read(true, r#"{"access_token":"a2","token_type":"DPoP"}"#);
    let session = Session::new(&replay, &tokens.expect("a token"), Key, draws_after(1));
    let refused = session.allow("http://pod.test/");
    assert!(matches!(refused, Err(ReadError::NotHttps { .. })));
}

#[test]
fn the_authorization_server_is_found_on_the_second_line_of_the_field() {
    let file = r#"{"exchanges": [{
        "request": {"method": "GET", "target": "https://pod.test/a", "headers": [["accept", "*/*"]]},
        "response": {"status": 401, "headers": [
            ["WWW-Authenticate", "Bearer realm=\"pod\""],
            ["WWW-Authenticate", "DPoP as_uri=\"https://as.test/\""]
        ]}
    }]}"#;
    let replay = Replay::from_json(file).expect("exchanges");
    let refused = Client::new(&replay).get("https://pod.test/a");
    let Err(ReadError::Status(response)) = refused else {
        panic!("no refusal by status");
    };
    let mut lines = response.header_lines("www-authenticate");
    let named = lines.find_map(|line| purrack_oidc::authorization_server(line).ok().flatten());
    assert_eq!(named.as_deref(), Some("https://as.test/"));
}

#[test]
fn a_provider_or_a_token_request_over_plain_http_is_refused_before_it_is_sent() {
    let replay = Replay::from_json(r#"{"exchanges": []}"#).expect("exchanges");
    let client = Client::new(&replay);
    let refused = client.provider("http://login.test/");
    assert!(matches!(
        refused,
        Err(LoginError::Read(ReadError::NotHttps { .. }))
    ));
    assert_eq!(replay.finish(), Ok(()));
}
