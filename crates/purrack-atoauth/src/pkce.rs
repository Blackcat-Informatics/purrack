// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Proof Key for Code Exchange (RFC 7636) with the method `S256` alone.

use core::fmt;

use purrack_atproto::{Cid, Codec};

/// The length of the unpadded base64url form of 32 bytes.
const CHALLENGE_LENGTH: usize = 43;

/// Why a PKCE value is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PkceError {
    /// The method is not `S256`. An absent method means `plain`, which is refused.
    Method,
    /// The verifier is not 43 to 128 unreserved characters.
    Verifier,
    /// The challenge is not the base64url form of a SHA-256 digest.
    Challenge,
    /// The verifier does not give the challenge.
    Mismatch,
}

impl fmt::Display for PkceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Method => "the code challenge method is not S256",
            Self::Verifier => "the code verifier is malformed",
            Self::Challenge => "the code challenge is malformed",
            Self::Mismatch => "the code verifier does not match the challenge",
        })
    }
}

impl core::error::Error for PkceError {}

/// A code verifier of RFC 7636, section 4.1. Its `Debug` form hides it.
#[derive(Clone, Copy)]
pub struct CodeVerifier<'a>(&'a str);

impl fmt::Debug for CodeVerifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeVerifier").finish_non_exhaustive()
    }
}

impl<'a> CodeVerifier<'a> {
    /// Read a verifier.
    ///
    /// # Errors
    /// [`PkceError::Verifier`] outside 43 to 128 characters of `A-Z`, `a-z`, `0-9`, `-`,
    /// `.`, `_` and `~`.
    pub fn parse(text: &'a str) -> Result<Self, PkceError> {
        let unreserved = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
        ((43..=128).contains(&text.len()) && text.bytes().all(unreserved))
            .then_some(Self(text))
            .ok_or(PkceError::Verifier)
    }

    /// The `S256` challenge: the unpadded base64url form of the SHA-256 of the verifier.
    #[must_use]
    pub fn challenge(&self) -> CodeChallenge {
        // A raw content identifier holds the SHA-256 digest of its bytes.
        let digest = *Cid::of(Codec::Raw, self.0.as_bytes()).digest();
        let mut text = [0; CHALLENGE_LENGTH];
        // The buffer has the exact length for 32 bytes, so the call cannot fail. If it
        // did, the text would hold zero bytes, which no received challenge can.
        let _ = thin_rust_base64::encode_url_to_slice(&digest, &mut text);
        CodeChallenge(text)
    }
}

/// An `S256` code challenge, which an authorization server keeps with its code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeChallenge([u8; CHALLENGE_LENGTH]);

impl CodeChallenge {
    /// Read the parameters `code_challenge` and `code_challenge_method` of a request.
    ///
    /// # Errors
    /// [`PkceError::Method`] for any method but `S256`, also an absent one, and
    /// [`PkceError::Challenge`] for a text that no SHA-256 digest gives.
    pub fn from_request(challenge: &str, method: Option<&str>) -> Result<Self, PkceError> {
        if method != Some("S256") {
            return Err(PkceError::Method);
        }
        let text: [u8; CHALLENGE_LENGTH] = challenge
            .as_bytes()
            .try_into()
            .map_err(|_length| PkceError::Challenge)?;
        let mut digest = [0; 32];
        thin_rust_base64::decode_url_to_slice(&text, &mut digest)
            .map_err(|_alphabet| PkceError::Challenge)?;
        Ok(Self(text))
    }

    /// The text of the challenge.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Check the verifier of a token request against this challenge.
    ///
    /// # Errors
    /// [`PkceError::Mismatch`].
    pub fn verify(&self, verifier: CodeVerifier<'_>) -> Result<(), PkceError> {
        (verifier.challenge() == *self)
            .then_some(())
            .ok_or(PkceError::Mismatch)
    }
}
