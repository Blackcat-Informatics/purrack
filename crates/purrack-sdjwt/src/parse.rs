// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The parts of the compact form.

use core::fmt;

use crate::error::SdJwtError;

/// The longest text that [`SdJwt::parse`] reads.
pub const MAX_TEXT_BYTES: usize = 1024 * 1024;

/// The most disclosures that [`SdJwt::parse`] reads.
pub const MAX_DISCLOSURES: usize = 1024;

/// A credential or a presentation in its compact form, in parts and not yet checked.
///
/// The parts keep the bytes in which they came, since the digests and the signatures are
/// over those bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SdJwt {
    /// The text up to and with the last tilde.
    credential: String,
    /// Where each part of `credential` ends, before its tilde. The first is the signed part.
    ends: Vec<usize>,
    key_binding: Option<String>,
}

/// Shows no part, since a disclosure holds a claim and its salt.
impl fmt::Debug for SdJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdJwt")
            .field("disclosures", &self.disclosures().count())
            .field("has_key_binding", &self.key_binding.is_some())
            .finish_non_exhaustive()
    }
}

impl SdJwt {
    /// Separate the parts of `text`. Nothing is checked beyond that.
    ///
    /// # Errors
    /// [`SdJwtError::Form`] if there is no tilde or a part is empty, and
    /// [`SdJwtError::Limit`] for a text that is too long or has too many disclosures.
    pub fn parse(text: &str) -> Result<Self, SdJwtError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(SdJwtError::Limit);
        }
        let (parts, key_binding) = text.rsplit_once('~').ok_or(SdJwtError::Form)?;
        let mut ends = Vec::new();
        let mut end = 0;
        for part in parts.split('~') {
            if part.is_empty() {
                return Err(SdJwtError::Form);
            }
            if ends.len() > MAX_DISCLOSURES {
                return Err(SdJwtError::Limit);
            }
            end += part.len();
            ends.push(end);
            end += 1;
        }
        Ok(Self {
            credential: format!("{parts}~"),
            ends,
            key_binding: (!key_binding.is_empty()).then(|| key_binding.to_owned()),
        })
    }

    /// The text in the compact form.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{}{}",
            self.credential,
            self.key_binding().unwrap_or_default()
        )
    }

    /// The part that the issuer signed.
    pub(crate) fn signed(&self) -> &str {
        self.parts().next().unwrap_or_default()
    }

    pub(crate) fn disclosures(&self) -> impl Iterator<Item = &str> {
        self.parts().skip(1)
    }

    /// The text that the digest of a key binding covers.
    pub(crate) fn credential(&self) -> &str {
        &self.credential
    }

    pub(crate) fn key_binding(&self) -> Option<&str> {
        self.key_binding.as_deref()
    }

    fn parts(&self) -> impl Iterator<Item = &str> {
        let starts = core::iter::once(0).chain(self.ends.iter().map(|end| end + 1));
        starts
            .zip(&self.ends)
            .filter_map(|(start, &end)| self.credential.get(start..end))
    }
}
