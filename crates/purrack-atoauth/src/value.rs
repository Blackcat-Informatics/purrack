// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The typed values from which the metadata documents are built.

use core::fmt;

use purrack_identity::{Endpoint, Network};

/// Why a text is not a value of the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueError {
    /// The text is not an HTTPS origin in its one spelling.
    Origin,
    /// The text is not an absolute path without a query or a fragment.
    Path,
    /// A scope is not a `scope-token` of RFC 6749, section 3.3, or is repeated.
    Scope,
    /// The scopes lack `atproto`.
    MissingAtproto,
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Origin => "the text is not an HTTPS origin",
            Self::Path => "the text is not the path of an endpoint",
            Self::Scope => "a scope is malformed or repeated",
            Self::MissingAtproto => "the scopes lack atproto",
        })
    }
}

impl core::error::Error for ValueError {}

/// An HTTPS origin, which names an issuer or a resource server.
///
/// It has one spelling: a lowercase scheme and host, no default port and no final slash.
/// So two origins are equal exactly if their bytes are.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Origin(String);

impl Origin {
    /// Read an origin. Nothing is normalized: another spelling is refused.
    ///
    /// # Errors
    /// [`ValueError::Origin`] for another spelling, for a path, a query, a fragment,
    /// user information or an IP address, and for a host that `network` does not admit.
    /// HTTP is refused on every network.
    pub fn parse(text: &str, network: Network) -> Result<Self, ValueError> {
        Endpoint::parse(text, network)
            .ok()
            .filter(|server| text.starts_with("https://") && server.to_string() == text)
            .map(|_server| Self(text.to_owned()))
            .ok_or(ValueError::Origin)
    }

    /// The text of the origin.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The path of an endpoint below the issuer, such as `/oauth/token`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Path(String);

impl Path {
    /// Read a path that starts with one slash.
    ///
    /// # Errors
    /// [`ValueError::Path`] for any other text, also one with a query, a fragment or a
    /// segment `.` or `..`.
    pub fn new(text: &str) -> Result<Self, ValueError> {
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte);
        let valid = text.starts_with('/')
            && !text.starts_with("//")
            && text.bytes().all(plain)
            && !text.split('/').any(|part| part == "." || part == "..");
        valid.then(|| Self(text.to_owned())).ok_or(ValueError::Path)
    }

    /// The text of the path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A set of scopes that holds `atproto`, which every session of the profile needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scopes(Vec<String>);

impl Scopes {
    /// Take the scopes in the order of the caller.
    ///
    /// # Errors
    /// [`ValueError::Scope`] and [`ValueError::MissingAtproto`].
    pub fn new<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Result<Self, ValueError> {
        let mut taken: Vec<String> = Vec::new();
        for scope in scopes {
            let well_formed = !scope.is_empty()
                && scope
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\'));
            if !well_formed || taken.iter().any(|known| known == scope) {
                return Err(ValueError::Scope);
            }
            taken.push(scope.to_owned());
        }
        if !taken.iter().any(|scope| scope == "atproto") {
            return Err(ValueError::MissingAtproto);
        }
        Ok(Self(taken))
    }

    /// Whether the set holds `scope`.
    #[must_use]
    pub fn contains(&self, scope: &str) -> bool {
        self.0.iter().any(|known| known == scope)
    }

    /// The scopes in their order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}
