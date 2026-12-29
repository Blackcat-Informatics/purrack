// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The identifiers of the protocol and their grammars.

use core::fmt;
use core::str::FromStr;

use crate::cid::Cid;
use crate::data::Object;
use crate::tid::Tid;

/// A text is not an identifier of the expected kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntaxError {
    /// The kind of identifier that was expected.
    pub expected: &'static str,
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the text is not {}", self.expected)
    }
}

impl core::error::Error for SyntaxError {}

/// Whether `text` is a hostname segment.
fn is_label(text: &str) -> bool {
    (1..=63).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !text.starts_with('-')
        && !text.ends_with('-')
}

fn starts_with_letter(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_alphabetic())
}

pub(crate) fn is_did(text: &str) -> bool {
    let Some((method, id)) = text
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    text.len() <= 2048
        && !method.is_empty()
        && method.bytes().all(|byte| byte.is_ascii_lowercase())
        && !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:%-".contains(&byte))
        && !id.ends_with([':', '%'])
}

pub(crate) fn is_handle(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(is_label)
        && text
            .rsplit_once('.')
            .is_some_and(|(_, last)| starts_with_letter(last))
}

pub(crate) fn is_nsid(text: &str) -> bool {
    let Some((authority, name)) = text.rsplit_once('.') else {
        return false;
    };
    authority.len() <= 253
        && authority.contains('.')
        && authority.split('.').all(is_label)
        && starts_with_letter(authority)
        && name.len() <= 63
        && starts_with_letter(name)
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

pub(crate) fn is_record_key(text: &str) -> bool {
    (1..=512).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:~".contains(&byte))
        && !matches!(text, "." | "..")
}

macro_rules! identifier {
    ($(#[$doc:meta])* $name:ident, $expected:literal, $check:path) => {
        $(#[$doc])*
        ///
        /// The spelling is kept, and comparison is by spelling.
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Check the syntax of `text`.
            ///
            /// # Errors
            /// [`SyntaxError`] if it does not follow the grammar.
            pub fn new(text: impl Into<String>) -> Result<Self, SyntaxError> {
                let text = text.into();
                if $check(&text) {
                    Ok(Self(text))
                } else {
                    Err(SyntaxError { expected: $expected })
                }
            }

            /// The spelling that was read.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.pad(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = SyntaxError;

            fn from_str(text: &str) -> Result<Self, SyntaxError> {
                Self::new(text)
            }
        }
    };
}

identifier! {
    /// A decentralized identifier of any method, the lasting name of an account.
    ///
    /// The grammar is the generic one of the protocol. Whether a method is
    /// supported, and whether percent signs encode anything, is for the resolver.
    Did, "a DID", is_did
}

identifier! {
    /// A handle, the hostname by which an account is known.
    ///
    /// Reserved domains such as `.local` pass, because they fail in resolution
    /// and not in syntax.
    Handle, "a handle", is_handle
}

identifier! {
    /// A namespaced identifier, the name of a Lexicon.
    Nsid, "an NSID", is_nsid
}

identifier! {
    /// The name of a record within its collection.
    RecordKey, "a record key", is_record_key
}

impl Did {
    /// The method, such as `plc`.
    #[must_use]
    pub fn method(&self) -> &str {
        self.0.split(':').nth(1).unwrap_or_default()
    }

    /// The part after the method.
    #[must_use]
    pub fn identifier(&self) -> &str {
        self.0.splitn(3, ':').nth(2).unwrap_or_default()
    }
}

impl Handle {
    /// This handle in lowercase, the form in which handles are compared.
    #[must_use]
    pub fn normalized(&self) -> Self {
        Self(self.0.to_ascii_lowercase())
    }
}

impl Nsid {
    /// The segment after the last period, whose case matters.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.rsplit('.').next().unwrap_or_default()
    }

    /// The domain that controls this name, in DNS order and lowercase.
    #[must_use]
    pub fn authority(&self) -> String {
        let labels: Vec<_> = self.0.rsplit('.').skip(1).collect();
        labels.join(".").to_ascii_lowercase()
    }

    /// This identifier with its authority in lowercase.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let (authority, name) = self.0.rsplit_once('.').unwrap_or_default();
        Self(format!("{}.{name}", authority.to_ascii_lowercase()))
    }
}

impl From<Tid> for RecordKey {
    fn from(tid: Tid) -> Self {
        // The digits of a TID are all permitted in a record key.
        Self(tid.to_string())
    }
}

/// The name of an account: its DID or its handle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtIdentifier {
    /// The lasting name.
    Did(Did),
    /// The name that can move to another account.
    Handle(Handle),
}

impl fmt::Display for AtIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Did(did) => did.fmt(f),
            Self::Handle(handle) => handle.fmt(f),
        }
    }
}

impl FromStr for AtIdentifier {
    type Err = SyntaxError;

    fn from_str(text: &str) -> Result<Self, SyntaxError> {
        // A handle has no colon, so the prefix decides.
        let identifier = if text.starts_with("did:") {
            Did::new(text).map(Self::Did)
        } else {
            Handle::new(text).map(Self::Handle)
        };
        identifier.ok().ok_or(SyntaxError {
            expected: "a DID or a handle",
        })
    }
}

/// An AT URI: `at://` and an account, then optionally a collection, then
/// optionally a record key.
///
/// The parts keep their spelling, and [`Display`](fmt::Display) writes the text
/// that was read. A query, a fragment and a space URI are refused.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtUri {
    authority: AtIdentifier,
    path: Option<(Nsid, Option<RecordKey>)>,
}

impl AtUri {
    /// The URI of one record.
    #[must_use]
    pub const fn record(authority: AtIdentifier, collection: Nsid, key: RecordKey) -> Self {
        Self {
            authority,
            path: Some((collection, Some(key))),
        }
    }

    /// The account.
    #[must_use]
    pub const fn authority(&self) -> &AtIdentifier {
        &self.authority
    }

    /// The collection.
    #[must_use]
    pub fn collection(&self) -> Option<&Nsid> {
        self.path.as_ref().map(|(collection, _)| collection)
    }

    /// The record key.
    #[must_use]
    pub fn record_key(&self) -> Option<&RecordKey> {
        self.path.as_ref()?.1.as_ref()
    }

    /// This URI with its handle and the authority of its collection in
    /// lowercase.
    #[must_use]
    pub fn normalized(&self) -> Self {
        Self {
            authority: match &self.authority {
                AtIdentifier::Handle(handle) => AtIdentifier::Handle(handle.normalized()),
                did @ AtIdentifier::Did(_) => did.clone(),
            },
            path: self
                .path
                .as_ref()
                .map(|(nsid, key)| (nsid.normalized(), key.clone())),
        }
    }
}

impl fmt::Display for AtUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at://{}", self.authority)?;
        if let Some((collection, key)) = &self.path {
            write!(f, "/{collection}")?;
            if let Some(key) = key {
                write!(f, "/{key}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for AtUri {
    type Err = SyntaxError;

    fn from_str(text: &str) -> Result<Self, SyntaxError> {
        let read = || {
            let mut parts = text.strip_prefix("at://")?.splitn(3, '/');
            let authority = parts.next()?.parse().ok()?;
            let collection = parts.next().map(Nsid::new).transpose().ok()?;
            // A further slash stays in the last part, which refuses it.
            let key = parts.next().map(RecordKey::new).transpose().ok()?;
            Some(Self {
                authority,
                path: collection.map(|collection| (collection, key)),
            })
        };
        read().ok_or(SyntaxError {
            expected: "an AT URI",
        })
    }
}

/// A reference to one version of a record: its URI and its content identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StrongRef {
    /// Where the record is.
    pub uri: AtUri,
    /// What the record holds.
    pub cid: Cid,
}

impl TryFrom<&Object> for StrongRef {
    type Error = SyntaxError;

    /// Read the string fields `uri` and `cid`. Other fields are ignored.
    fn try_from(object: &Object) -> Result<Self, SyntaxError> {
        let expected = SyntaxError {
            expected: "a strong reference",
        };
        let uri = object
            .text("uri")
            .and_then(|text| text.parse().ok())
            .ok_or(expected)?;
        let cid = object
            .text("cid")
            .and_then(|text| text.parse().ok())
            .ok_or(expected)?;
        Ok(Self { uri, cid })
    }
}
