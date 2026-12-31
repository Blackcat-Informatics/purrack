// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P-256 key of the host, which signs proofs with ES256.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

use purrack_exchange::{Clock, Entropy, Unavailable, UnixTime};
use purrack_oidc::{InvalidScalar, P256ProofKey, ProofKey, Target, proof};
use thin_rust_base64::{
    decode_url_to_slice, decoded_url_len, encode_url_to_slice, encoded_url_len,
};
use thin_rust_ecdsa::p256::{Signature, VerifyingKey};

/// The private key of appendix A.3 of RFC 7515, which signs with ES256.
const D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

fn bytes(text: &str) -> Vec<u8> {
    let mut out = vec![0; decoded_url_len(text.as_bytes()).unwrap()];
    decode_url_to_slice(text.as_bytes(), &mut out).unwrap();
    out
}

fn scalar() -> [u8; 32] {
    bytes(D).try_into().unwrap()
}

fn text(bytes: &[u8]) -> String {
    let mut out = vec![0; encoded_url_len(bytes.len()).unwrap()];
    encode_url_to_slice(bytes, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// A host whose clock and random bytes are fixed, so that a proof is the same each time.
struct Host;

impl Clock for Host {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(1_790_000_000_000_000))
    }
}

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        out.fill(7);
        Ok(())
    }
}

fn target() -> Target<'static> {
    Target {
        method: "GET",
        url: "https://pod.test/profile",
        access_token: None,
        nonce: None,
    }
}

/// The public point of the key, in the compressed form that the verifier reads.
fn compressed(x: &[u8], y: &[u8]) -> [u8; 33] {
    let mut out = [0; 33];
    out[0] = 2 | (y[31] & 1);
    out[1..].copy_from_slice(x);
    out
}

#[test]
fn the_point_of_the_rfc_7515_key_is_the_one_its_scalar_gives() {
    let key = P256ProofKey::from_scalar(&scalar()).unwrap();
    let public = key.public_key();
    assert_eq!(text(&public.x), X);
    assert_eq!(text(&public.y), Y);
}

#[test]
fn a_proof_is_signed_by_the_key_that_its_header_names() {
    let key = P256ProofKey::from_scalar(&scalar()).unwrap();
    let made = proof(&key, &Host, target()).unwrap();
    let parts: Vec<&str> = made.split('.').collect();
    let [_, _, signature] = parts[..] else {
        panic!("a proof has three parts");
    };
    let signed = format!("{}.{}", parts[0], parts[1]);
    let public = key.public_key();
    let verifier = VerifyingKey::from_bytes(&compressed(&public.x, &public.y)).unwrap();
    let signature: [u8; 64] = bytes(signature).try_into().unwrap();
    let signature = Signature::from_bytes(&signature);
    assert!(verifier.verify_any_s(signed.as_bytes(), &signature).is_ok());
    let changed = format!("{signed}x");
    assert!(
        verifier
            .verify_any_s(changed.as_bytes(), &signature)
            .is_err()
    );
}

#[test]
fn the_same_message_gives_the_same_signature() {
    let key = P256ProofKey::from_scalar(&scalar()).unwrap();
    let message = b"a proof";
    assert_eq!(key.sign(message), key.sign(message));
}

#[test]
fn a_scalar_outside_the_curve_is_refused() {
    for scalar in [[0; 32], [0xff; 32]] {
        assert_eq!(
            P256ProofKey::from_scalar(&scalar).err(),
            Some(InvalidScalar)
        );
    }
}

#[test]
fn the_private_scalar_does_not_appear_in_debug_output() {
    let key = P256ProofKey::from_scalar(&scalar()).unwrap();
    let shown = format!("{key:?}");
    assert!(!shown.contains(D), "{shown}");
}
