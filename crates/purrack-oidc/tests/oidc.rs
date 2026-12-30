// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Proofs against the examples of RFC 9449, and the rules for an ID token.

use std::cell::Cell;

use purrack_exchange::{Clock, Entropy, Unavailable, UnixTime};
use purrack_oidc::{
    Expected, IdToken, ProofError, ProofKey, PublicKey, SignError, Target, TokenError, TokenRules,
    proof, read_id_token,
};
use thin_rust_base64::{Whitespace, decode_to_slice, encode_to_slice, encoded_len};

/// The proof of RFC 9449, figure 2, without its line wrapping.
const TOKEN_REQUEST: &str = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg";
/// The proof of figure 13.
const RESOURCE_REQUEST: &str = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA";
/// The thumbprint of the same key, in figure 9.
const THUMBPRINT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn encode(bytes: &[u8]) -> String {
    let mut text = vec![0; encoded_len(bytes.len()).expect("a length")];
    encode_to_slice(bytes, &mut text).expect("room for the text");
    let text = String::from_utf8(text).expect("ASCII");
    text.trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn decode<const N: usize>(text: &str) -> [u8; N] {
    let mut text = text.replace('-', "+").replace('_', "/");
    text.push_str(&"=".repeat(text.len().next_multiple_of(4) - text.len()));
    let mut bytes = [0; N];
    let len = decode_to_slice(text.as_bytes(), Whitespace::Refuse, &mut bytes).expect("base64");
    assert_eq!(len, N);
    bytes
}

fn public_key() -> PublicKey {
    PublicKey {
        x: decode("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs"),
        y: decode("9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"),
    }
}

/// Holds the key of the examples, whose private part is not published. It gives
/// the published signature, and only for the message that was signed.
struct Recorded(&'static str);

impl ProofKey for Recorded {
    fn public_key(&self) -> PublicKey {
        public_key()
    }

    #[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError> {
        let (signed, signature) = self.0.rsplit_once('.').expect("a signed proof");
        if message == signed.as_bytes() {
            Ok(decode(signature))
        } else {
            Err(SignError)
        }
    }
}

/// Signs every message with zeros.
struct Zeros;

impl ProofKey for Zeros {
    fn public_key(&self) -> PublicKey {
        public_key()
    }

    fn sign(&self, _: &[u8]) -> Result<[u8; 64], SignError> {
        Ok([0; 64])
    }
}

struct Host {
    seconds: u64,
    random: Option<[u8; 12]>,
    drawn: Cell<usize>,
}

impl Host {
    fn new(seconds: u64, identifier: &str) -> Self {
        Self {
            seconds,
            random: Some(decode(identifier)),
            drawn: Cell::new(0),
        }
    }
}

impl Clock for Host {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(self.seconds * 1_000_000))
    }
}

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        self.drawn.set(self.drawn.get() + 1);
        let random = self.random.ok_or(Unavailable { what: "entropy" })?;
        out.copy_from_slice(&random);
        Ok(())
    }
}

const TOKEN_TARGET: Target<'static> = Target {
    method: "POST",
    url: "https://server.example.com/token",
    access_token: None,
    nonce: None,
};

#[test]
fn the_proofs_of_rfc_9449_are_made_byte_for_byte() {
    let host = Host::new(1_562_262_616, "-BwC3ESc6acc2lTc");
    let made = proof(&Recorded(TOKEN_REQUEST), &host, TOKEN_TARGET);
    assert_eq!(made.as_deref(), Ok(TOKEN_REQUEST));

    // The hash of the access token joins the claims, and the query stays out.
    let host = Host::new(1_562_262_618, "e1j3V_bKic8-LAEB");
    let target = Target {
        method: "GET",
        url: "https://resource.example.org/protectedresource?part=1#top",
        access_token: Some("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
        nonce: None,
    };
    let made = proof(&Recorded(RESOURCE_REQUEST), &host, target);
    assert_eq!(made.as_deref(), Ok(RESOURCE_REQUEST));

    let target = Target {
        url: "https://resource.example.org/protectedresource#top",
        ..target
    };
    let made = proof(&Recorded(RESOURCE_REQUEST), &host, target);
    assert_eq!(made.as_deref(), Ok(RESOURCE_REQUEST));

    assert_eq!(encode(&public_key().thumbprint()), THUMBPRINT);
}

#[test]
fn a_server_nonce_joins_the_claims() {
    let host = Host::new(7, "-BwC3ESc6acc2lTc");
    let target = Target {
        nonce: Some("eyJ7S_zG.eyJH0-Z.HX4w-7v"),
        ..TOKEN_TARGET
    };
    let made = proof(&Zeros, &host, target).expect("a proof");
    let claims = r#"{"jti":"-BwC3ESc6acc2lTc","htm":"POST","htu":"https://server.example.com/token","iat":7,"nonce":"eyJ7S_zG.eyJH0-Z.HX4w-7v"}"#;
    assert_eq!(
        made.split('.').nth(1),
        Some(encode(claims.as_bytes()).as_str())
    );
}

#[test]
fn a_target_that_cannot_be_sent_gives_no_proof_and_draws_nothing() {
    let host = Host::new(7, "-BwC3ESc6acc2lTc");
    let secret = Some("secret token\r\n");
    let target = TOKEN_TARGET;
    let url = |url| ("URL", Target { url, ..target });
    let token = |access_token| {
        (
            "access token",
            Target {
                access_token,
                ..target
            },
        )
    };
    let nonce = |nonce| ("nonce", Target { nonce, ..target });
    let targets = [
        (
            "method",
            Target {
                method: "GET /",
                ..target
            },
        ),
        (
            "method",
            Target {
                method: "",
                ..target
            },
        ),
        url("/token"),
        url("https:///token"),
        url("https://:443/token"),
        url("https://a.test/a b"),
        // A proof is not secret, so a password in it would be told.
        url("https://user:pw@a.test/x"),
        // The request for a bare origin has the path `/`, and servers compare it.
        url("https://a.test"),
        url("https://a.test?x=1"),
        token(secret),
        token(Some("")),
        nonce(Some("")),
        nonce(Some("a\nb")),
        nonce(Some("a\"b")),
    ];
    for (part, target) in targets {
        let made = proof(&Zeros, &host, target);
        assert_eq!(made, Err(ProofError::Target { part }), "{target:?}");
    }
    assert_eq!(host.drawn.get(), 0);
    let shown = format!(
        "{:?}",
        Target {
            url: "https://a.test/?key=secret",
            ..target
        }
    );
    assert!(!shown.contains("secret"));
}

#[test]
fn a_host_or_a_key_that_fails_gives_no_proof() {
    let mut host = Host::new(7, "-BwC3ESc6acc2lTc");
    let refused = proof(&Recorded(TOKEN_REQUEST), &host, TOKEN_TARGET);
    assert_eq!(refused, Err(ProofError::Sign(SignError)));
    host.random = None;
    let missing = proof(&Zeros, &host, TOKEN_TARGET);
    assert_eq!(
        missing,
        Err(ProofError::Host(Unavailable { what: "entropy" }))
    );
}

const ISSUER: &str = "https://login.test/";
const CLIENT: &str = "https://app.test/id";
const CLAIMS: &str = r#"{"webid":"https://pod.test/card#me","iss":"https://login.test/","sub":"cat","aud":["https://app.test/id","solid"],"azp":"https://app.test/id","iat":1000,"exp":2000,"nonce":"n1","cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}}"#;

fn token(header: &str, claims: &str) -> String {
    let part = |text: &str| encode(text.as_bytes());
    format!("{}.{}.{}", part(header), part(claims), part("signature"))
}

fn read_by(rules: TokenRules, text: &str, seconds: u64) -> Result<IdToken, TokenError> {
    let expected = Expected {
        rules,
        issuer: ISSUER,
        client_id: CLIENT,
        key: &public_key(),
        nonce: Some("n1"),
        now: UnixTime::from_micros(seconds * 1_000_000),
    };
    let token = read_id_token(text, &expected)?;
    assert_eq!(token.webid(), "https://pod.test/card#me");
    token.confirm(&["https://other.test/".to_owned(), ISSUER.to_owned()])
}

fn read_at(text: &str, seconds: u64) -> Result<IdToken, TokenError> {
    read_by(TokenRules::SolidOidc, text, seconds)
}

/// The claims of the token of the Community Solid Server, version 7, which names the
/// client alone in `aud` and has no `cnf`.
fn community_claims() -> String {
    let cnf = r#","cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}"#;
    CLAIMS.replace(cnf, "").replace(
        r#"["https://app.test/id","solid"]"#,
        r#""https://app.test/id""#,
    )
}

#[test]
fn the_community_rules_accept_a_string_audience_that_the_strict_rules_refuse() {
    let text = token(r#"{"alg":"ES256"}"#, &community_claims());
    assert!(read_by(TokenRules::CommunityServer, &text, 1999).is_ok());
    assert_eq!(
        read_by(TokenRules::SolidOidc, &text, 1999),
        Err(TokenError::Claim { name: "aud" })
    );
}

#[test]
fn the_community_rules_accept_no_cnf_that_the_strict_rules_refuse() {
    // Only the absence of `cnf` is relaxed here, so the audience stays as the specification has it.
    let without = CLAIMS.replace(
        r#","cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}"#,
        "",
    );
    let text = token(r#"{"alg":"ES256"}"#, &without);
    assert!(read_by(TokenRules::CommunityServer, &text, 1999).is_ok());
    assert_eq!(
        read_by(TokenRules::SolidOidc, &text, 1999),
        Err(TokenError::Claim { name: "cnf" })
    );
}

#[test]
fn the_community_rules_relax_only_those_two_points() {
    // A `cnf` that is there must match, and an audience that is a list must name the client and `solid` alone.
    let wrong_key = CLAIMS.replace("0ZcO", "1ZcO");
    let text = token(r#"{"alg":"ES256"}"#, &wrong_key);
    assert_eq!(
        read_by(TokenRules::CommunityServer, &text, 1999),
        Err(TokenError::Mismatch { name: "jkt" })
    );
    let extra = CLAIMS.replace(r#""solid"]"#, r#""solid","https://evil.test"]"#);
    let text = token(r#"{"alg":"ES256"}"#, &extra);
    assert_eq!(
        read_by(TokenRules::CommunityServer, &text, 1999),
        Err(TokenError::Mismatch { name: "aud" })
    );
    let other = community_claims().replace(
        r#""aud":"https://app.test/id""#,
        r#""aud":"https://b.test/""#,
    );
    let text = token(r#"{"alg":"ES256"}"#, &other);
    assert_eq!(
        read_by(TokenRules::CommunityServer, &text, 1999),
        Err(TokenError::Mismatch { name: "aud" })
    );
}

#[test]
fn the_rules_of_the_community_server_accept_its_token_and_keep_the_other_checks() {
    let read = |claims: &str| {
        let text = token(r#"{"alg":"ES256"}"#, claims);
        read_by(TokenRules::CommunityServer, &text, 1999)
    };
    // `aud` and `cnf` of version 7 of that server.
    let cnf = r#","cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}"#;
    let list = r#"["https://app.test/id","solid"]"#;
    let short = CLAIMS
        .replace(cnf, "")
        .replace(list, r#""https://app.test/id""#);
    assert!(!short.contains("cnf") && !short.contains("solid"));
    assert!(read(&short).is_ok());
    assert!(read(CLAIMS).is_ok());
    let strict = token(r#"{"alg":"ES256"}"#, &short);
    assert_eq!(
        read_at(&strict, 1999),
        Err(TokenError::Claim { name: "aud" })
    );

    let mismatch = |name| Err(TokenError::Mismatch { name });
    let other = short.replace(
        r#""aud":"https://app.test/id""#,
        r#""aud":"https://b.test/""#,
    );
    assert_eq!(read(&other), mismatch("aud"));
    assert_eq!(read(&CLAIMS.replace("0ZcO", "1ZcO")), mismatch("jkt"));
    assert_eq!(read(&short.replace("n1", "n2")), mismatch("nonce"));
}

#[test]
fn a_token_is_accepted_and_each_neighbor_with_one_fault_is_refused() {
    let header = r#"{"alg":"ES256"}"#;
    let valid = token(header, CLAIMS);
    let accepted = read_at(&valid, 1999).expect("a valid token");
    assert_eq!((accepted.issuer(), accepted.expires()), (ISSUER, 2000));
    assert_eq!(read_at(&valid, 2000), Err(TokenError::Expired));

    let claim = |name| TokenError::Claim { name };
    let mismatch = |name| TokenError::Mismatch { name };
    let faults = [
        (r#","solid"]"#, "]", mismatch("aud")),
        (r#"["https://app.test/id","#, "[", mismatch("aud")),
        (
            r#"["https://app.test/id","solid"]"#,
            r#""solid""#,
            claim("aud"),
        ),
        (
            r#""azp":"https://app.test/id""#,
            r#""azp":"https://b.test/""#,
            mismatch("azp"),
        ),
        (
            r#""iss":"https://login.test/""#,
            r#""iss":"https://login.test""#,
            mismatch("iss"),
        ),
        (r#""nonce":"n1""#, r#""nonce":"n2""#, mismatch("nonce")),
        (r#""nonce":"n1","#, "", claim("nonce")),
        ("0ZcO", "1ZcO", mismatch("jkt")),
        (r#""jkt""#, r#""kid""#, claim("jkt")),
        (r#""webid""#, r#""web""#, claim("webid")),
        ("2000", r#""2000""#, claim("exp")),
        (r#""iat":1000,"#, "", claim("iat")),
        (
            r#""solid"]"#,
            r#""solid","https://evil.test"]"#,
            mismatch("aud"),
        ),
        (r#""solid"]"#, r#""solid",5]"#, claim("aud")),
        (r#""azp":"https://app.test/id","#, "", claim("azp")),
        (r#""cnf""#, r#""x""#, claim("cnf")),
        (r#"{"jkt":"#, r#"{"jkt":"a","jkt":"#, claim("cnf")),
        (
            "https://pod.test/card#me",
            "file:///etc/passwd",
            claim("webid"),
        ),
        // Readers differ on which of two repeated claims counts.
        (
            r#""sub":"cat""#,
            r#""iss":"https://evil.test/""#,
            TokenError::Form,
        ),
    ];
    for (from, to, error) in faults {
        assert!(CLAIMS.contains(from), "{from}");
        let text = token(header, &CLAIMS.replacen(from, to, 1));
        assert_eq!(read_at(&text, 1999), Err(error), "{from} to {to}");
    }

    let unsigned = [
        token(r#"{"alg":"None"}"#, CLAIMS),
        token(r#"{"alg":"none"}"#, CLAIMS),
        token("{}", CLAIMS),
        valid.rsplit_once('.').expect("a signature").0.to_owned() + ".",
        format!("{valid}="),
        format!("{valid}.a"),
        String::new(),
    ];
    for text in unsigned {
        assert_eq!(read_at(&text, 1999), Err(TokenError::Form), "{text}");
    }
}

#[test]
fn a_token_whose_issuer_the_profile_does_not_list_is_refused() {
    let expected = Expected {
        rules: TokenRules::SolidOidc,
        issuer: ISSUER,
        client_id: CLIENT,
        key: &public_key(),
        nonce: None,
        now: UnixTime::from_micros(0),
    };
    let text = token(r#"{"alg":"ES256"}"#, CLAIMS);
    let confirm = |issuers: &[String]| {
        let token = read_id_token(&text, &expected).expect("a token");
        token.confirm(issuers)
    };
    assert!(confirm(&[ISSUER.to_owned()]).is_ok());
    let refused = confirm(&["https://other.test/".to_owned()]);
    assert_eq!(refused, Err(TokenError::Issuer));
    assert_eq!(confirm(&[]), Err(TokenError::Issuer));
}

#[test]
fn the_server_of_a_resource_challenge_is_read_by_its_as_uri() {
    let named =
        purrack_oidc::authorization_server(r#"DPoP algs="ES256", as_uri="https://login.test/""#);
    assert_eq!(named, Ok(Some("https://login.test/".to_owned())));
    let uma = purrack_oidc::authorization_server(
        r#"Bearer realm="pod", UMA ticket="t", as_uri="https://uma.test/""#,
    );
    assert_eq!(uma.expect("a line").as_deref(), Some("https://uma.test/"));
    let other = purrack_oidc::authorization_server(r#"Bearer realm="pod""#);
    assert_eq!(other, Ok(None));
    assert!(purrack_oidc::authorization_server(r#"DPoP as_uri="https://login.test/"#).is_err());
}
