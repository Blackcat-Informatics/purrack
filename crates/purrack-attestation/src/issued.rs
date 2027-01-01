// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Whether one certificate issued another, by RFC 5280, section 6.1, for a path of one step.

use purrack_exchange::UnixTime;
use thin_rust_ecdsa::p256::{Signature, VerifyingKey};
use thin_rust_x509::{Certificate, PublicKey, SignatureAlgorithm};

use crate::certificate::{is_valid_at, names};

/// Whether `authority` is an authority that signed `certificate`, which is none itself, and
/// both are valid at `now`. The signature is ECDSA on P-256 with SHA-256.
pub(crate) fn has_issued(
    authority: &Certificate<'_>,
    certificate: &Certificate<'_>,
    now: UnixTime,
) -> bool {
    let is_ca = |one: &Certificate<'_>| one.basic_constraints().is_some_and(|basic| basic.is_ca());
    let may_sign = authority
        .key_usage()
        .is_some_and(|usage| usage.key_cert_sign());
    is_ca(authority)
        && may_sign
        && !is_ca(certificate)
        && is_valid_at(authority, now)
        && is_valid_at(certificate, now)
        && is_named_by(authority, certificate)
        && has_signed(authority, certificate)
}

/// Whether the issuer name of `certificate` has the same bytes as the subject name of
/// `authority`. The attributes that `thin-rust-x509` gives leave out other types, such as an
/// organizational unit, and the grouping of the attributes.
fn is_named_by(authority: &Certificate<'_>, certificate: &Certificate<'_>) -> bool {
    match (names(authority), names(certificate)) {
        (Some((_, subject)), Some((issuer, _))) => subject == issuer,
        _ => false,
    }
}

fn has_signed(authority: &Certificate<'_>, certificate: &Certificate<'_>) -> bool {
    if certificate.signature_algorithm() != SignatureAlgorithm::EcdsaSha256 {
        return false;
    }
    let Some(key) = key(authority.public_key()) else {
        return false;
    };
    // X.509 permits both values of `s`.
    signature(certificate.signature()).is_some_and(|signature| {
        key.verify_any_s(certificate.tbs(), &Signature::from_bytes(&signature))
            .is_ok()
    })
}

/// The key of a point `0x04, x, y` on P-256.
fn key(key: PublicKey<'_>) -> Option<VerifyingKey> {
    let PublicKey::P256(point) = key else {
        return None;
    };
    let (x, y) = point.strip_prefix(&[4])?.split_at_checked(32)?;
    let mut compressed = [0; 33];
    let (sign, rest) = compressed.split_first_mut()?;
    *sign = 2 + (y.last()? & 1);
    rest.copy_from_slice(x);
    let key = VerifyingKey::from_bytes(&compressed).ok()?;
    (key.coordinates().1 == y).then_some(key)
}

/// The bytes `r ‖ s` of the DER form `SEQUENCE { INTEGER r, INTEGER s }` of RFC 3279, section
/// 2.2.3.
fn signature(der: &[u8]) -> Option<[u8; 64]> {
    // Two integers of at most 33 bytes need no long form of a length.
    let [0x30, length, content @ ..] = der else {
        return None;
    };
    if usize::from(*length) != content.len() {
        return None;
    }
    let mut bytes = [0; 64];
    let (r, s) = bytes.split_at_mut(32);
    let rest = integer(content, r)?;
    integer(rest, s)?.is_empty().then_some(bytes)
}

/// Write the positive INTEGER at the start of `der` to the end of `out`, which is zero, and give
/// the rest.
fn integer<'a>(der: &'a [u8], out: &mut [u8]) -> Option<&'a [u8]> {
    let [0x02, length, rest @ ..] = der else {
        return None;
    };
    let (value, rest) = rest.split_at_checked(usize::from(*length))?;
    let value = match value {
        // A zero in front is there only to keep the number positive.
        [0, next, ..] if *next >= 0x80 => value.get(1..)?,
        [first, ..] if (1..0x80).contains(first) => value,
        _ => return None,
    };
    let start = out.len().checked_sub(value.len())?;
    out.get_mut(start..)?.copy_from_slice(value);
    Some(rest)
}
