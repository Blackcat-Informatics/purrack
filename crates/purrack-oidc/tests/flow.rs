// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The metadata of a provider and the steps of a login.

use std::cell::Cell;

use purrack_exchange::{Entropy, Unavailable};
use purrack_oidc::{Application, FlowError, Grant, Login, Provider, ProviderError, Tokens};

const ISSUER: &str = "https://login.test/";
const BACK: &str = "https://app.test/back";
const METADATA: &str = r#"{"issuer":"https://login.test/","authorization_endpoint":"https://login.test/auth","token_endpoint":"https://login.test/token","scopes_supported":["openid","offline_access","webid"],"grant_types_supported":["authorization_code","refresh_token","client_credentials"],"dpop_signing_alg_values_supported":["RS256","ES256"],"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}"#;
const PUBLIC: Application<'static> = Application {
    id: "https://app.test/id",
    secret: None,
};
/// The verifier of RFC 7636, appendix B, as bytes.
const VERIFIER: [u8; 32] = [
    116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77,
    105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
];

/// Gives the verifier of the example first, and then bytes that count up.
#[derive(Default)]
struct Host(Cell<u8>);

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        match self.0.replace(self.0.get() + 1) {
            0 => out.copy_from_slice(&VERIFIER),
            count => out.fill(count),
        }
        Ok(())
    }
}

/// 32 bytes of 1 and of 2, in base64url.
const STATE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
const NONCE: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn provider() -> Provider {
    Provider::read(METADATA, ISSUER).expect("the metadata")
}

#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn login() -> Login {
    Login::start(&provider(), PUBLIC, BACK, false, &Host::default()).expect("a login")
}

#[test]
fn metadata_is_found_below_the_issuer_and_must_name_it() {
    let below = |issuer| Provider::metadata_url(issuer);
    let expected = Some("https://login.test/.well-known/openid-configuration".to_owned());
    assert_eq!(below("https://login.test"), expected);
    assert_eq!(below(ISSUER), expected);
    assert_eq!(
        below("https://a.test/tenant/").as_deref(),
        Some("https://a.test/tenant/.well-known/openid-configuration")
    );
    assert_eq!(below("https://a.test/?tenant=1"), None);
    assert_eq!(below("login.test"), None);
    // A login sends its secret, so an issuer that is not secure is no issuer at all.
    assert_eq!(below("http://login.test/"), None);

    // One slash makes another issuer, since tokens are compared with it as text.
    let other = Provider::read(METADATA, "https://login.test");
    assert_eq!(other, Err(ProviderError::Issuer));
}

#[test]
fn a_provider_that_cannot_serve_a_solid_client_is_refused() {
    let unsupported = |name, needs| ProviderError::Unsupported { name, needs };
    let member = |name| ProviderError::Member { name };
    let faults = [
        (
            r#","webid"]"#,
            "]",
            unsupported("scopes_supported", "webid"),
        ),
        (
            r#""scopes_supported""#,
            r#""x""#,
            unsupported("scopes_supported", "webid"),
        ),
        (
            r#","ES256"]"#,
            "]",
            unsupported("dpop_signing_alg_values_supported", "ES256"),
        ),
        (
            r#"["S256"]"#,
            r#"["plain"]"#,
            unsupported("code_challenge_methods_supported", "S256"),
        ),
        (
            "https://login.test/token",
            "/token",
            member("token_endpoint"),
        ),
        (
            "https://login.test/token",
            "http://login.test/token",
            member("token_endpoint"),
        ),
        (
            "https://login.test/auth",
            "http://login.test/auth",
            member("authorization_endpoint"),
        ),
        (
            r#"["S256"]"#,
            r#""S256""#,
            member("code_challenge_methods_supported"),
        ),
        (r#""token_endpoint""#, r#""issuer""#, ProviderError::Form),
    ];
    for (from, to, error) in faults {
        assert!(METADATA.contains(from), "{from}");
        let text = METADATA.replacen(from, to, 1);
        assert_eq!(Provider::read(&text, ISSUER), Err(error), "{from} to {to}");
    }
    // A provider need not say which algorithms and challenges it takes.
    let silent = METADATA
        .replace("dpop_signing_alg_values_supported", "x")
        .replace("code_challenge_methods_supported", "y");
    assert!(Provider::read(&silent, ISSUER).is_ok());
}

#[test]
fn a_login_carries_the_challenge_and_its_code_request_the_verifier() {
    let login = login();
    // The challenge is the one of RFC 7636, appendix B.
    assert_eq!(
        login.url(),
        format!(
            "https://login.test/auth?response_type=code&client_id=https%3A%2F%2Fapp.test%2Fid&redirect_uri=https%3A%2F%2Fapp.test%2Fback&state={STATE}&nonce={NONCE}&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&scope=openid%20webid"
        )
    );
    assert_eq!(login.nonce(), NONCE);

    let back = format!("{BACK}?code=a%2Bb+c&state={STATE}&iss=https%3A%2F%2Flogin.test%2F#top");
    let request = login
        .finish(&back)
        .expect("a grant")
        .request(&provider(), PUBLIC)
        .expect("a request");
    assert_eq!(request.url, "https://login.test/token");
    assert_eq!(request.authorization, None);
    assert_eq!(
        request.body,
        "grant_type=authorization_code&code=a%2Bb%20c&redirect_uri=https%3A%2F%2Fapp.test%2Fback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&client_id=https%3A%2F%2Fapp.test%2Fid"
    );
}

#[test]
fn an_answer_to_another_login_is_refused_before_its_error_counts() {
    let login = login();
    let finish = |query: &str| login.finish(&format!("{BACK}?{query}")).map(|_| ());
    let not_ours = |part| Err(FlowError::NotOurs { part });
    let invalid = |part| Err(FlowError::Answer { part });
    let ours = format!("state={STATE}&iss=https%3A%2F%2Flogin.test%2F");

    assert_eq!(finish(&format!("{ours}&code=c")), Ok(()));
    assert_eq!(finish("error=access_denied&state=other"), not_ours("state"));
    assert_eq!(finish("code=c"), not_ours("state"));
    let evil = format!("state={STATE}&iss=https%3A%2F%2Fevil.test%2F&code=c");
    assert_eq!(finish(&evil), not_ours("iss"));
    // This provider says that it always names itself.
    assert_eq!(finish(&format!("state={STATE}&code=c")), invalid("iss"));
    assert_eq!(finish(&ours), invalid("code"));
    assert_eq!(finish(&format!("{ours}&code=c&code=d")), invalid("code"));
    let refused = FlowError::Refused {
        code: "access_denied".to_owned(),
    };
    assert_eq!(finish(&format!("{ours}&error=access_denied")), Err(refused));
    // The browser sent no proof, so there is none to repeat with a nonce.
    let refused = FlowError::Refused {
        code: "use_dpop_nonce".to_owned(),
    };
    assert_eq!(
        finish(&format!("{ours}&error=use_dpop_nonce")),
        Err(refused)
    );
    // A code with a line break does not reach a log.
    assert_eq!(finish(&format!("{ours}&error=a%0Ab")), invalid("error"));
}

#[test]
fn an_agent_and_a_refresh_use_the_secret_in_the_header_alone() {
    let application = Application {
        id: "a:b",
        secret: Some("p+q"),
    };
    let provider = provider();
    let request = Grant::agent(&provider)
        .expect("a grant")
        .request(&provider, application)
        .expect("a request");
    // The text is `a%3Ab:p%2Bq`.
    assert_eq!(
        request.authorization.as_deref(),
        Some("Basic YSUzQWI6cCUyQnE=")
    );
    assert_eq!(request.body, "grant_type=client_credentials&scope=webid");
    let request = Grant::refresh(&provider, "r/1")
        .request(&provider, application)
        .expect("a request");
    assert_eq!(request.body, "grant_type=refresh_token&refresh_token=r%2F1");
    assert!(!format!("{application:?} {request:?}").contains("p+q"));

    let without = METADATA.replace(r#","client_credentials""#, "");
    let provider = Provider::read(&without, ISSUER).expect("the metadata");
    assert_eq!(
        Grant::agent(&provider).map(|_| ()),
        Err(FlowError::NoAgents)
    );
}

#[test]
fn only_a_token_that_is_bound_to_the_key_is_accepted() {
    let body = r#"{"access_token":"secret-a","token_type":"DPoP","expires_in":300,"id_token":"secret-i","refresh_token":"secret-r"}"#;
    let tokens = Tokens::read(true, body).expect("the tokens");
    assert_eq!(tokens.access, "secret-a");
    assert_eq!(tokens.id.as_deref(), Some("secret-i"));
    assert_eq!(tokens.refresh.as_deref(), Some("secret-r"));
    assert_eq!(tokens.lasts, Some(300));
    assert!(!format!("{tokens:?}").contains("secret"));

    let invalid = |part| Err(FlowError::Answer { part });
    let bearer = body.replace("DPoP", "Bearer");
    assert_eq!(Tokens::read(true, &bearer), invalid("token_type"));
    let absent = body.replace("access_token", "x");
    assert_eq!(Tokens::read(true, &absent), invalid("access_token"));
    assert_eq!(Tokens::read(true, "<html>"), invalid("body"));

    let refusal = |code: &str| Tokens::read(false, &format!(r#"{{"error":"{code}"}}"#));
    assert_eq!(refusal("use_dpop_nonce"), Err(FlowError::NonceNeeded));
    let refused = FlowError::Refused {
        code: "invalid_grant".to_owned(),
    };
    assert_eq!(refusal("invalid_grant"), Err(refused));
}

#[test]
fn a_grant_is_refused_by_any_other_issuer() {
    let grant = Grant::agent(&provider()).expect("a grant");
    let other = Provider::read(
        &METADATA.replace(
            r#""issuer":"https://login.test/""#,
            r#""issuer":"https://b.test/""#,
        ),
        "https://b.test/",
    )
    .expect("the metadata");
    let refused = grant.request(&other, PUBLIC);
    assert_eq!(refused.err(), Some(FlowError::NotOurs { part: "issuer" }));
}

#[test]
fn a_login_returns_only_to_an_https_address_without_a_fragment() {
    for redirect in ["http://app.test/back", "https://app.test/back#a", "/back"] {
        let refused = Login::start(&provider(), PUBLIC, redirect, false, &Host::default());
        assert_eq!(refused.err(), Some(FlowError::RedirectUrl), "{redirect}");
    }
}
