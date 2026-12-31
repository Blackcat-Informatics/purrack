// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The certificate that an issuer signs with, by ETSI TS 119 412-6 and TS 119 472-1.

use core::fmt;

use purrack_exchange::UnixTime;
use purrack_sdjwt::Es256PublicKey;
use purrdf_lex::json::{Object, Value};
use thin_rust_base64::{
    Whitespace, decode_to_slice, decode_url_to_slice, decoded_len, decoded_url_len,
    encode_url_to_slice,
};
use thin_rust_sha2::Sha256;
use thin_rust_x509::{AttributeKind, Certificate, CertificateError, PublicKey, Time};

use crate::attestation::Kind;

/// Why a certificate is not the one that an attestation is signed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerCertificateError {
    /// The bytes are no certificate that the reader accepts.
    Unreadable(CertificateError),
    /// The header has neither `x5t#S256` nor `x5c`, so nothing signed names a certificate.
    Unnamed,
    /// This header parameter names another certificate, or does not have its form.
    Other(&'static str),
    /// The key usage is absent, or does not permit this kind of attestation.
    KeyUsage,
    /// Neither the certificate nor this claim states the fact.
    Missing(&'static str),
}

impl fmt::Display for IssuerCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => error.fmt(f),
            Self::Unnamed => f.write_str("the header names no certificate"),
            Self::Other(name) => write!(f, "`{name}` does not name this certificate"),
            Self::KeyUsage => f.write_str("the key usage does not permit this attestation"),
            Self::Missing(name) => {
                write!(f, "neither the certificate nor `{name}` states this fact")
            }
        }
    }
}

impl core::error::Error for IssuerCertificateError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Unreadable(error) => Some(error),
            _ => None,
        }
    }
}

/// The certificate that the signed header of a credential names.
///
/// It says what the certificate states, and not that anyone trusts it. The caller builds the
/// path to a trusted list, and checks revocation.
#[derive(Clone, Debug)]
pub struct IssuerCertificate<'a>(Certificate<'a>);

impl<'a> IssuerCertificate<'a> {
    /// Read `der`, the DER bytes of the certificate that `header` names. The caller takes them
    /// from `x5u`, where the resource is PEM text, or from the first entry of `x5c`, which is
    /// base64 of DER. The caller decodes the PEM or the base64 first.
    ///
    /// Each of `x5t#S256` and `x5c` that is there must name it, and one of them must be there.
    /// The address in `x5u` alone names no certificate, since its server can change the answer.
    ///
    /// # Errors
    /// [`IssuerCertificateError::Unnamed`], [`IssuerCertificateError::Other`] or
    /// [`IssuerCertificateError::Unreadable`].
    pub fn read(header: &Object, der: &'a [u8]) -> Result<Self, IssuerCertificateError> {
        let (digest, chain) = (header.get(DIGEST), header.get(CHAIN));
        if digest.is_none() && chain.is_none() {
            return Err(IssuerCertificateError::Unnamed);
        }
        if let Some(digest) = digest {
            let stated = digest.as_str().and_then(decode_digest);
            if stated != Some(Sha256::digest(der)) {
                return Err(IssuerCertificateError::Other(DIGEST));
            }
        }
        if let Some(chain) = chain {
            let first = chain.as_array().and_then(|chain| chain.first());
            let first = first.and_then(Value::as_str).and_then(decode_certificate);
            if first.as_deref() != Some(der) {
                return Err(IssuerCertificateError::Other(CHAIN));
            }
        }
        Certificate::parse(der)
            .map(Self)
            .map_err(IssuerCertificateError::Unreadable)
    }

    /// The key, if it is one for ES256. Use it to check the signature of the credential, so
    /// that the certificate is that of the signer.
    #[must_use]
    pub fn key(&self) -> Option<Es256PublicKey> {
        let PublicKey::P256(point) = self.0.public_key() else {
            return None;
        };
        // The point has the form 0x04, x, y.
        let (x, y) = point.get(1..)?.split_at_checked(32)?;
        let jwk = Object::new()
            .with("kty", "EC")
            .with("crv", "P-256")
            .with("x", encode(x)?)
            .with("y", encode(y)?);
        Es256PublicKey::from_jwk(&Value::Object(jwk)).ok()
    }

    /// Whether `now` lies in the period of the certificate, with its first and last second.
    #[must_use]
    pub fn is_valid_at(&self, now: UnixTime) -> bool {
        let validity = self.0.validity();
        let now = i64::try_from(now.seconds()).unwrap_or(i64::MAX);
        (seconds(validity.not_before())..=seconds(validity.not_after())).contains(&now)
    }

    /// The registered name of a legal person, or else the common name.
    #[must_use]
    pub fn name(&self) -> Option<&'a str> {
        self.subject(AttributeKind::OrganizationName)
            .or_else(|| self.subject(AttributeKind::CommonName))
    }

    /// The country of the subject.
    #[must_use]
    pub fn country(&self) -> Option<&'a str> {
        self.subject(AttributeKind::CountryName)
    }

    /// The registration number of a legal person, such as `VATBE-0876866142`, as the
    /// certificate states it. Its structure is not checked, whatever its scheme.
    #[must_use]
    pub fn registration(&self) -> Option<&'a str> {
        self.subject(AttributeKind::OrganizationIdentifier)
    }

    /// Everything that the certificate states, for the path to a trusted list.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate<'a> {
        &self.0
    }

    /// Check that the key may sign an attestation of `kind`.
    ///
    /// The key usage is one of the types of ETSI EN 319 412-2, table 1. A qualified or
    /// public-sector attestation needs type A, B or F, which commit to the content. Person
    /// identification data also permits type C, and a non-qualified attestation C and D.
    ///
    /// # Errors
    /// [`IssuerCertificateError::KeyUsage`].
    pub fn check_key_usage(&self, kind: Kind) -> Result<(), IssuerCertificateError> {
        let is_permitted = self.0.key_usage().is_some_and(|usage| {
            let agrees = usage.key_encipherment() || usage.key_agreement();
            let is_other = usage.data_encipherment()
                || usage.key_cert_sign()
                || usage.crl_sign()
                || usage.encipher_only()
                || usage.decipher_only();
            let commits = usage.non_repudiation();
            !is_other
                && match (commits, usage.digital_signature(), agrees) {
                    // Types A, B and F.
                    (true, false, false) | (true, true, _) => true,
                    // Type C.
                    (false, true, false) => matches!(kind, Kind::Pid | Kind::NonQualified),
                    // Type D.
                    (false, true, true) => kind == Kind::NonQualified,
                    _ => false,
                }
        });
        is_permitted
            .then_some(())
            .ok_or(IssuerCertificateError::KeyUsage)
    }

    /// Check that a qualified or public-sector attestation states the name and the country of
    /// its issuer, in this certificate or in `claims`. Other kinds have no such rule.
    ///
    /// This is for an issuer and a wallet, which see each claim. A verifier cannot tell a
    /// claim that is absent from one that the holder hides.
    ///
    /// # Errors
    /// [`IssuerCertificateError::Missing`] with the name of the claim.
    pub fn check_issuer(&self, kind: Kind, claims: &Object) -> Result<(), IssuerCertificateError> {
        if !matches!(kind, Kind::Qualified | Kind::PublicSector) {
            return Ok(());
        }
        for (stated, claim) in [
            (self.name(), "issuing_authority"),
            (self.country(), "issuing_country"),
        ] {
            if stated.is_none() && !claims.contains_key(claim) {
                return Err(IssuerCertificateError::Missing(claim));
            }
        }
        Ok(())
    }

    fn subject(&self, kind: AttributeKind) -> Option<&'a str> {
        // The reader checked every attribute, so none is an error.
        let mut attributes = self.0.subject().attributes().flatten();
        let found = attributes.find(|attribute| attribute.kind == kind)?;
        (!found.text.is_empty()).then_some(found.text)
    }
}

/// The digest of the certificate, by RFC 7515, section 4.1.8.
const DIGEST: &str = "x5t#S256";

/// The certificate and its path, by RFC 7515, section 4.1.6.
const CHAIN: &str = "x5c";

fn decode_digest(text: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    if decoded_url_len(text.as_bytes()).ok()? != digest.len() {
        return None;
    }
    decode_url_to_slice(text.as_bytes(), &mut digest).ok()?;
    Some(digest)
}

/// The text is base64 with padding, and not base64url.
fn decode_certificate(text: &str) -> Option<Vec<u8>> {
    let text = text.as_bytes();
    let mut der = vec![0; decoded_len(text, Whitespace::Refuse).ok()?];
    decode_to_slice(text, Whitespace::Refuse, &mut der).ok()?;
    Some(der)
}

fn encode(coordinate: &[u8]) -> Option<String> {
    // 32 bytes give 43 characters.
    let mut text = vec![0; 43];
    encode_url_to_slice(coordinate, &mut text).ok()?;
    String::from_utf8(text).ok()
}

/// Seconds since the epoch. The reader accepts only a day that the calendar has.
fn seconds(time: Time) -> i64 {
    // The year starts in March, so that the leap day is its last.
    let (year, month) = (i64::from(time.year()), i64::from(time.month()));
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year / 4 - year / 100 + year / 400;
    let day_of_year = (153 * month + 2) / 5 + i64::from(time.day()) - 1;
    // 719468 days lie between 0000-03-01 and 1970-01-01.
    let days = 365 * year + leap_days + day_of_year - 719_468;
    let minutes = (days * 24 + i64::from(time.hour())) * 60 + i64::from(time.minute());
    minutes * 60 + i64::from(time.second())
}
