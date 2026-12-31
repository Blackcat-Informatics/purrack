// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Signatures on both curves, against the interoperability tests of the protocol and
//! against `tools/identity_fixture.py`, which has an ECDSA of its own.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_atproto::{Cid, Codec, Data, Limits, Object};
use purrack_identity::{
    Curve, InvalidScalar, MemoryKey, PublicKey, Purpose, SecretKey, SignError, verify_signature,
};
use purrdf_lex::json::{self, Value};

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).expect("a text")
}

/// Standard base64, which the data model of the protocol reads.
fn base64(text: &str) -> Vec<u8> {
    let bytes = format!(r#"{{"value":{{"$bytes":"{text}"}}}}"#);
    let bytes = Object::from_json(&bytes, Limits::DEFAULT).expect("base64");
    match bytes.get("value") {
        Some(Data::Bytes(bytes)) => bytes.clone(),
        _ => Vec::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// The key that `tools/identity_fixture.py` makes from this seed.
fn seeded(curve: Curve, seed: &str) -> MemoryKey {
    let mut scalar = *Cid::of(Codec::Raw, seed.as_bytes()).digest();
    // The generator adds one, and no seed here ends in the byte 255.
    scalar[31] += 1;
    MemoryKey::from_scalar(curve, &scalar, &[Purpose::PlcOperation]).expect("a key")
}

#[test]
fn the_interoperability_cases_have_the_stated_result() {
    let cases = include_str!("interop/crypto/signature-fixtures.json");
    let cases = json::read(cases).expect("JSON cases");
    let cases = cases.as_array().expect("an array");
    assert_eq!(cases.len(), 6);
    for case in cases {
        let key = PublicKey::from_did_key(text(case, "publicKeyDid")).expect("a key");
        let other = match key.curve() {
            Curve::P256 => Curve::K256,
            Curve::K256 => Curve::P256,
        };
        let elsewhere = PublicKey::from_legacy(other, text(case, "publicKeyMultibase"));
        let elsewhere = elsewhere.expect("the form of a key");
        let message = base64(text(case, "messageBase64"));
        // A signature in DER has another length, so it never gets as far as the check.
        let signature = <[u8; 64]>::try_from(base64(text(case, "signatureBase64")));
        let holds = signature.is_ok_and(|signature| {
            // Another message or the same point on the other curve must not pass.
            assert!(!verify_signature(&key, b"another", &signature));
            assert!(!verify_signature(&elsewhere, &message, &signature));
            verify_signature(&key, &message, &signature)
        });
        let stated = case.get("validSignature").and_then(Value::as_bool);
        assert_eq!(Some(holds), stated, "{}", text(case, "comment"));
    }
}

#[test]
fn a_key_signs_each_operation_as_the_generator_does() {
    let record = json::read(include_str!("fixture/account.json")).expect("a record");
    let entries = record.get("entries").and_then(Value::as_array);
    let owner = seeded(Curve::P256, "purrack fixture: recovery key of the owner");
    let host = seeded(Curve::K256, "purrack fixture: rotation key of the new host");
    let mut counts = [0, 0];
    for entry in entries.expect("the entries") {
        let operation = entry.pointer("/log/operation").expect("an operation");
        let operation = json::write_compact(operation);
        let operation = Object::from_json(&operation, Limits::DEFAULT).expect("an object");
        let mut fields = operation.into_entries();
        fields.retain(|(name, _)| name != "sig");
        let message = Object::new(fields).expect("an object").to_drisl();

        let digest = hex(Cid::of(Codec::Raw, &message).digest());
        assert_eq!(digest, text(entry, "messageSha256"));

        let signer = text(entry, "signer");
        let place = usize::from(signer != owner.public_key().to_did_key());
        let key = [&owner, &host][place];
        assert_eq!(key.public_key().to_did_key(), signer);
        let signature = key
            .sign(Purpose::PlcOperation, &message)
            .expect("a signature");
        assert_eq!(hex(&signature), text(entry, "signature"));
        assert!(verify_signature(&key.public_key(), &message, &signature));
        let other = [&host, &owner][place];
        assert!(!verify_signature(&other.public_key(), &message, &signature));
        counts[place] += 1;
    }
    assert_eq!(counts, [3, 2]);
}

#[test]
fn a_key_signs_for_its_purposes_alone() {
    let both = [Purpose::Commit, Purpose::PlcOperation];
    for allowed in both {
        let key = MemoryKey::from_scalar(Curve::K256, &[7; 32], &[allowed]).expect("a key");
        for purpose in both {
            let refusal = key.sign(purpose, b"a message").err();
            let expected = (purpose != allowed).then_some(SignError::Purpose(purpose));
            assert_eq!(refusal, expected);
        }
    }
}

#[test]
fn a_key_for_spaces_secrets_signs_nothing() {
    let all = [Purpose::SpacesKem, Purpose::Commit, Purpose::PlcOperation];
    // Also a key that the host names for signing too.
    for held in [&all[..1], &all[..]] {
        let key = MemoryKey::from_scalar(Curve::P256, &[7; 32], held).expect("a key");
        for purpose in all {
            let refusal = key.sign(purpose, b"a message").err();
            assert_eq!(refusal, Some(SignError::Purpose(purpose)), "{held:?}");
        }
    }
}

#[test]
fn a_scalar_outside_the_curve_is_refused() {
    for curve in [Curve::P256, Curve::K256] {
        for scalar in [[0; 32], [0xff; 32]] {
            let key = MemoryKey::from_scalar(curve, &scalar, &[]);
            assert_eq!(key.err(), Some(InvalidScalar), "{curve:?}");
        }
    }
}
