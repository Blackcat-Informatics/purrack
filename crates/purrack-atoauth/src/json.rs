// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The bounded reading of a metadata document that was fetched.

use core::fmt;

use purrdf_lex::json::{self, Object, Value};

/// The longest metadata document that the crate reads.
pub const MAX_METADATA_BYTES: usize = 64 * 1024;

const MAX_DEPTH: usize = 32;

/// Why bytes are not a metadata document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonError {
    /// There are more than [`MAX_METADATA_BYTES`].
    TooLong,
    /// The bytes are not one JSON object in UTF-8 with unique names.
    NotAnObject,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "the document is longer than {MAX_METADATA_BYTES} bytes"),
            Self::NotAnObject => f.write_str("the document is not one JSON object"),
        }
    }
}

impl core::error::Error for JsonError {}

pub(crate) fn read_object(bytes: &[u8]) -> Result<Object, JsonError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(JsonError::TooLong);
    }
    let text = core::str::from_utf8(bytes).map_err(|_not_utf8| JsonError::NotAnObject)?;
    let limits = json::Limits {
        unique_members: true,
        ..json::Limits::with_depth(MAX_DEPTH)
    };
    json::read_with(text, limits)
        .ok()
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .ok_or(JsonError::NotAnObject)
}

/// The strings of the array `name`, or `None` if it is absent, is not an array or holds
/// anything but strings.
pub(crate) fn strings<'a>(object: &'a Object, name: &str) -> Option<Vec<&'a str>> {
    object
        .get(name)?
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect()
}
