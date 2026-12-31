// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Credentials under real ES256 signatures, and the keys that are refused.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

mod common;

use common::{ACCEPT, credential, policy, signed, value};
use purrack_exchange::{Entropy, Unavailable};
use purrack_sdjwt::{
    Challenge, Es256PublicKey, Es256SigningKey, InvalidKey, Issuance, Jws, KeyBinding, SdJwt,
    SdJwtError, SigningKey, es256_holder,
};
use purrdf_lex::json::{Object, Value};

const SHOP: &str = "https://shop.test";

struct Host;

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        out.fill(9);
        Ok(())
    }
}

fn key(byte: u8) -> Es256SigningKey {
    Es256SigningKey::from_scalar(&[byte; 32]).unwrap()
}

/// A presentation of a credential for the key 2, signed by `issuer` and bound by `holder`.
fn presentation(issuer: &Es256SigningKey, holder: &Es256SigningKey) -> String {
    let named = Object::new().with("jwk", key(2).public_key().to_jwk());
    let issuance = Issuance {
        kind: "dc+sd-jwt",
        header: Object::new(),
        claims: Object::new().with("cnf", named).with("name", "Ada"),
        hideable: &["/name"],
    };
    let accept = policy(ACCEPT);
    let challenge = Challenge {
        audience: SHOP,
        nonce: "n-1",
        now: accept.now,
    };
    let held = issuance
        .sign(issuer, &Host)
        .unwrap()
        .accept(&accept)
        .unwrap();
    let sent = held.present(&["/name"]).unwrap();
    sent.bind(&challenge, holder).unwrap()
}

fn verify(text: &str) -> Result<bool, SdJwtError> {
    let trusted = key(1).public_key();
    let issuer = |credential: &Jws<'_>| trusted.has_signed(credential);
    let binding = KeyBinding::Required {
        nonce: "n-1",
        max_age: 60,
        holder: &es256_holder,
    };
    let seen = SdJwt::parse(text)?.verify(&policy(&issuer), SHOP, binding)?;
    Ok(seen.is_bound())
}

#[test]
fn only_the_keys_of_the_issuer_and_the_holder_make_a_presentation_that_holds() {
    assert_eq!(verify(&presentation(&key(1), &key(2))), Ok(true));
    assert_eq!(
        verify(&presentation(&key(3), &key(2))),
        Err(SdJwtError::IssuerSignature)
    );
    assert_eq!(
        verify(&presentation(&key(1), &key(3))),
        Err(SdJwtError::HolderSignature)
    );
    // The signature of this one is a word.
    let forged = credential::<&str>("{}", &[]);
    assert_eq!(verify(&forged), Err(SdJwtError::IssuerSignature));
}

#[test]
fn a_signature_counts_for_es256_alone_and_with_its_full_length() {
    let public = key(1).public_key();
    let claims_signed_as = |algorithm: &str| {
        let header = format!(r#"{{"alg":"{algorithm}"}}"#);
        let unsigned = signed(&header, "{}", "");
        let message = unsigned.trim_end_matches('.');
        let signature = key(1).sign(message.as_bytes()).unwrap();
        (message.to_owned(), signature)
    };
    let holds = |message: &str, signature: &[u8]| {
        let mut text = vec![0; thin_rust_base64::encoded_url_len(signature.len()).unwrap()];
        thin_rust_base64::encode_url_to_slice(signature, &mut text).unwrap();
        let text = format!("{message}.{}", String::from_utf8(text).unwrap());
        public.has_signed(&Jws::read(&text, &["ES256", "ES384"]).unwrap())
    };
    let (message, signature) = claims_signed_as("ES256");
    assert!(holds(&message, &signature));
    assert!(!holds(&message, &signature[..63]));
    assert!(!holds(&message, &[&signature[..], &[0]].concat()));
    let (message, signature) = claims_signed_as("ES384");
    assert!(!holds(&message, &signature));
}

#[test]
fn a_json_web_key_that_is_not_for_es256_signatures_is_refused() {
    let good = key(2).public_key().to_jwk();
    let read = |jwk: Object| Es256PublicKey::from_jwk(&Value::Object(jwk));
    assert_eq!(read(good.clone()), Ok(key(2).public_key()));
    let stated = good.clone().with("use", "sig").with("alg", "ES256");
    let stated = stated.with("key_ops", Value::array(["verify"]));
    assert_eq!(read(stated), Ok(key(2).public_key()));

    let other = key(3).public_key().to_jwk();
    let replaced: [(&str, Value); 9] = [
        ("kty", "OKP".into()),
        ("crv", "secp256k1".into()),
        ("x", "AA".into()),
        // The point of another key has this coordinate, so the pair is not on the curve.
        ("y", other.get("y").unwrap().clone()),
        ("alg", "ES384".into()),
        ("use", "enc".into()),
        ("key_ops", Value::array(["sign"])),
        ("key_ops", "verify".into()),
        ("d", "AA".into()),
    ];
    for (name, value) in replaced {
        let mut jwk = good.clone();
        jwk.insert(name, value);
        assert_eq!(read(jwk), Err(InvalidKey), "{name}");
    }
    let mut repeated = good;
    repeated.push("kty", "EC");
    assert_eq!(read(repeated), Err(InvalidKey));
}

#[test]
fn a_claim_that_names_no_single_json_web_key_has_no_holder() {
    let sent = presentation(&key(1), &key(2));
    let (_, proof) = sent.rsplit_once('~').unwrap();
    let proof = Jws::read(proof, &["ES256"]).unwrap();
    let named = Object::new().with("jwk", key(2).public_key().to_jwk());
    assert!(es256_holder(&proof, &Value::Object(named.clone())));
    let same = key(2).public_key().to_jwk();
    let second: [(&str, Value); 3] = [
        ("jwk", same.into()),
        ("jwe", "a".into()),
        ("jku", "a".into()),
    ];
    for (name, value) in second {
        let mut two = named.clone();
        two.push(name, value);
        assert!(!es256_holder(&proof, &Value::Object(two)), "{name}");
    }
    assert!(!es256_holder(&proof, &value(r#"{"kid":"key-2"}"#)));
}

#[test]
fn a_scalar_outside_the_curve_is_refused() {
    for scalar in [[0; 32], [0xff; 32]] {
        assert_eq!(
            Es256SigningKey::from_scalar(&scalar).err(),
            Some(InvalidKey)
        );
    }
}
