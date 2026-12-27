// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The refusals of the data model.

use core::fmt;

use purrdf_lex::{cbor, json};

/// Why a value is not AT Protocol data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataError {
    /// The input is longer than [`Limits::max_bytes`](crate::Limits::max_bytes).
    TooLong {
        /// The limit in bytes.
        limit: usize,
    },
    /// Arrays and objects nest deeper than
    /// [`Limits::max_depth`](crate::Limits::max_depth).
    TooDeep {
        /// The limit in open arrays and objects.
        limit: u8,
    },
    /// The input is not one CBOR item in deterministic encoding.
    Cbor(cbor::DecodeError),
    /// The input is not one JSON text, or an object repeats a name.
    Json(json::Error),
    /// The top-level value is not an object.
    NotAnObject,
    /// An object repeats this key.
    DuplicateKey(String),
    /// A CBOR map has a key that is not a string.
    KeyNotAString,
    /// A number has a fractional part or is a CBOR float.
    Float,
    /// An integer does not fit 64 signed bits.
    IntegerRange,
    /// A CBOR tag other than 42.
    Tag(u64),
    /// A CBOR simple value other than `false`, `true` and `null`.
    Simple(u8),
    /// A link is not a content identifier of the permitted form.
    InvalidLink,
    /// `$bytes` is not standard base64 text.
    InvalidBytes,
    /// `$link` or `$bytes` stands beside another key, or in a map where JSON
    /// would read it as a link or bytes.
    ReservedKey(&'static str),
    /// `$type` is empty or not a string.
    InvalidType,
    /// An object of type `blob` lacks this field or holds a wrong value in it.
    InvalidBlob(&'static str),
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { limit } => write!(f, "the input is longer than {limit} bytes"),
            Self::TooDeep { limit } => write!(f, "arrays and objects nest deeper than {limit}"),
            Self::Cbor(_) => f.write_str("not one deterministic CBOR item"),
            Self::Json(_) => f.write_str("not one JSON text with unique names"),
            Self::NotAnObject => f.write_str("the top-level value is not an object"),
            Self::DuplicateKey(key) => write!(f, "an object repeats the key {key:?}"),
            Self::KeyNotAString => f.write_str("a map key is not a string"),
            Self::Float => f.write_str("a number is not an integer"),
            Self::IntegerRange => f.write_str("an integer does not fit 64 signed bits"),
            Self::Tag(tag) => write!(f, "CBOR tag {tag} is not a link"),
            Self::Simple(value) => write!(f, "CBOR simple value {value} is not permitted"),
            Self::InvalidLink => f.write_str("a link is not a DRISL or raw SHA-256 CID"),
            Self::InvalidBytes => f.write_str("$bytes is not a base64 string"),
            Self::ReservedKey(key) => write!(f, "{key} is reserved for a value of its own"),
            Self::InvalidType => f.write_str("$type is not a nonempty string"),
            Self::InvalidBlob(field) => write!(f, "the field {field} of a blob is not valid"),
        }
    }
}

impl core::error::Error for DataError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Cbor(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}
