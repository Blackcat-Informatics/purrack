// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The header and the signature of a `JAdES` baseline B signature, by ETSI TS 119 182-1 V1.2.1.

use purrack_sdjwt::Jws;
use purrdf_lex::json::Value;

use crate::certificate::{IssuerCertificate, IssuerCertificateError};

/// Why a signature is not accepted. Each type that is signed this way has the same cases in its
/// own error.
pub(crate) enum JadesError {
    SigningTime,
    Header(&'static str),
    Signer(IssuerCertificateError),
    SignerKey,
    Signature,
}

/// Check the header and the signature, and give the certificate of the signer.
pub(crate) fn check_signature<'a>(
    jws: &Jws<'_>,
    der: &'a [u8],
) -> Result<IssuerCertificate<'a>, JadesError> {
    let header = jws.protected_header();
    // The claimed time of signing is `iat` from 15 July 2025 on, which is before the profiles.
    if header.get("iat").and_then(Value::as_u64).is_none() {
        return Err(JadesError::SigningTime);
    }
    // `sigD` and `b64` need `crit`, which the reader refuses, so they stand alone here.
    for name in ["sigT", "sigD", "b64", "x5t"] {
        if header.contains_key(name) {
            return Err(JadesError::Header(name));
        }
    }
    let signer = IssuerCertificate::read(header, der).map_err(JadesError::Signer)?;
    let key = signer.key().ok_or(JadesError::SignerKey)?;
    if !key.has_signed(jws) {
        return Err(JadesError::Signature);
    }
    Ok(signer)
}
