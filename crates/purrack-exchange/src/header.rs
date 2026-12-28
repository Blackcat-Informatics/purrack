// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Response header fields as typed values.
//!
//! Each function reads the value of one field line. A response can hold several
//! lines of one name. Read each by itself, so that a malformed line does not
//! hide a valid one. Some hosts, such as `fetch`, join the lines with commas.
//! A fault then refuses them all.
//!
//! A field value is bytes, and a function reads text. The host decodes the
//! bytes as UTF-8, or maps each byte to the character of that number as `fetch`
//! does. The grammars give no meaning to a character beyond ASCII, so both ways
//! give the same structure. The text that a function returns stays in the chosen
//! decoding, so the host encodes an entity tag in the way in which it decoded it.
//! Only the second way keeps a tag that is not UTF-8.

mod challenge;
mod link;
mod reader;

use core::fmt;

pub use challenge::{Challenge, Credentials, www_authenticate};
pub use link::{Link, link};
use reader::Reader;

/// A field value does not follow its grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderError {
    /// What was expected.
    pub expected: &'static str,
    /// Where, as a number of bytes from the start of the value.
    pub at: usize,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "expected {} at byte {}", self.expected, self.at)
    }
}

impl core::error::Error for HeaderError {}

/// A parameter: its name in lowercase, and its value without quotation.
pub type Parameter = (String, String);

/// The first value of the parameter with this lowercase name.
fn parameter<'a>(parameters: &'a [Parameter], name: &str) -> Option<&'a str> {
    parameters
        .iter()
        .find(|(known, _)| known == name)
        .map(|(_, value)| value.as_str())
}

/// The validator of one representation, from the field `ETag`.
///
/// [`Display`](fmt::Display) writes the text for `If-Match` and
/// `If-None-Match`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntityTag {
    weak: bool,
    opaque: String,
}

impl EntityTag {
    /// Whether the tag only claims an equivalent representation. A weak tag
    /// cannot guard a write.
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        self.weak
    }

    /// Whether both tags are strong and equal, the comparison of `If-Match`.
    #[must_use]
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.weak && self == other
    }

    /// Whether the tags are equal apart from their strength, the comparison of
    /// `If-None-Match`.
    #[must_use]
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.opaque == other.opaque
    }
}

impl fmt::Display for EntityTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = if self.weak { "W/" } else { "" };
        write!(f, "{prefix}\"{}\"", self.opaque)
    }
}

/// Read the field `ETag`.
///
/// # Errors
/// [`HeaderError`] if the value is no entity tag.
pub fn etag(value: &str) -> Result<EntityTag, HeaderError> {
    let mut reader = Reader::new(value);
    reader.space();
    let weak = reader.eat("W/");
    reader.expect("\"", "a quoted entity tag")?;
    // A backslash is an ordinary character here and escapes nothing.
    let opaque = reader.take_while(|c| c == '!' || (c > '"' && !c.is_ascii_control()));
    reader.expect("\"", "the closing quotation mark")?;
    reader.end()?;
    Ok(EntityTag {
        weak,
        opaque: opaque.to_owned(),
    })
}

/// Read the field `Allow`: the methods that a resource supports. Their case
/// matters. An empty list means that it supports none.
///
/// # Errors
/// [`HeaderError`] if the value is no list of tokens.
pub fn allow(value: &str) -> Result<Vec<String>, HeaderError> {
    let mut reader = Reader::new(value);
    let mut methods = Vec::new();
    while reader.next_item(methods.is_empty())? {
        methods.push(reader.token("a method")?.to_owned());
    }
    Ok(methods)
}

/// A media type, or a range of them such as `text/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRange {
    kind: String,
    subtype: String,
    parameters: Vec<Parameter>,
}

impl MediaRange {
    /// The type in lowercase, or `*`.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The subtype in lowercase, or `*`.
    #[must_use]
    pub fn subtype(&self) -> &str {
        &self.subtype
    }

    /// The parameters in their order.
    #[must_use]
    pub fn parameters(&self) -> &[Parameter] {
        &self.parameters
    }

    /// Whether the range includes the media type `kind/subtype`, in any case.
    /// The parameters are left to the caller.
    #[must_use]
    pub fn includes(&self, kind: &str, subtype: &str) -> bool {
        (self.kind == "*" || self.kind.eq_ignore_ascii_case(kind))
            && (self.subtype == "*" || self.subtype.eq_ignore_ascii_case(subtype))
    }
}

/// Read one of the fields `Accept-Patch`, `Accept-Post` and `Accept-Put`: the
/// media types that the method accepts. An empty value gives an empty list, also
/// for `Accept-Patch`, whose grammar asks for at least one type.
///
/// # Errors
/// [`HeaderError`] if the value is no list of media ranges.
pub fn media_ranges(value: &str) -> Result<Vec<MediaRange>, HeaderError> {
    let mut reader = Reader::new(value);
    let mut ranges = Vec::new();
    while reader.next_item(ranges.is_empty())? {
        let kind = reader.token("a media type")?.to_ascii_lowercase();
        reader.expect("/", "a slash and a subtype")?;
        let at = reader.at();
        let subtype = reader.token("a subtype")?.to_ascii_lowercase();
        if kind == "*" && subtype != "*" {
            return Err(HeaderError {
                expected: "the subtype *",
                at,
            });
        }
        let mut parameters = Vec::new();
        while reader.semicolon() {
            if reader.at_token() {
                let name = reader.token("a parameter")?.to_ascii_lowercase();
                reader.expect("=", "the value of the parameter")?;
                parameters.push((name, reader.value()?));
            }
        }
        ranges.push(MediaRange {
            kind,
            subtype,
            parameters,
        });
    }
    Ok(ranges)
}
