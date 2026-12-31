// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Credentials with any content, under a signature that is only a word.

use purrack_exchange::UnixTime;
use purrack_sdjwt::{IssuerCheck, Policy};
use purrdf_lex::json::{self, Value};
use thin_rust_base64::{encode_url_to_slice, encoded_url_len};

/// The time of every test, in seconds.
pub(crate) const NOW: u64 = 1_790_000_000;

/// The check for a test whose subject is not the signature.
pub(crate) const ACCEPT: IssuerCheck<'static> = &|_| true;

pub(crate) fn policy(issuer: IssuerCheck<'_>) -> Policy<'_> {
    Policy {
        algorithms: &["ES256"],
        types: &["dc+sd-jwt"],
        required: &[],
        now: UnixTime::from_micros(NOW * 1_000_000),
        leeway: 0,
        issuer,
    }
}

pub(crate) fn value(text: &str) -> Value {
    json::read(text).unwrap()
}

pub(crate) fn encode(text: &str) -> String {
    let mut out = vec![0; encoded_url_len(text.len()).unwrap()];
    encode_url_to_slice(text.as_bytes(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// A signed part with this header and payload.
pub(crate) fn signed(header: &str, payload: &str, signature: &str) -> String {
    format!(
        "{}.{}.{}",
        encode(header),
        encode(payload),
        encode(signature)
    )
}

/// A credential with this payload and these disclosures.
pub(crate) fn credential<T: AsRef<str>>(payload: &str, disclosures: &[T]) -> String {
    let mut text = signed(r#"{"alg":"ES256","typ":"dc+sd-jwt"}"#, payload, "issuer") + "~";
    for disclosure in disclosures {
        text = text + disclosure.as_ref() + "~";
    }
    text
}
