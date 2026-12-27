// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The string formats of Lexicon.

use purrdf_iri::{langtag, parse_uri};
use purrdf_xsd::rfc3339::{self, LeapSecond, Separator};

use crate::syntax::{AtUri, is_did, is_handle, is_nsid, is_record_key};
use crate::tid::Tid;

/// The first second of year zero, in seconds since the Unix epoch.
const YEAR_ZERO: i64 = -62_167_219_200;

/// A named restriction on the text of a string.
#[derive(Clone, Copy, Debug)]
pub(super) struct Format {
    pub(super) name: &'static str,
    pub(super) accepts: fn(&str) -> bool,
}

const FORMATS: [Format; 11] = [
    Format {
        name: "at-identifier",
        accepts: |text| is_did(text) || is_handle(text),
    },
    Format {
        name: "at-uri",
        accepts: is_at_uri,
    },
    Format {
        name: "cid",
        accepts: is_cid,
    },
    Format {
        name: "datetime",
        accepts: is_datetime,
    },
    Format {
        name: "did",
        accepts: is_did,
    },
    Format {
        name: "handle",
        accepts: is_handle,
    },
    Format {
        name: "language",
        accepts: is_language,
    },
    Format {
        name: "nsid",
        accepts: is_nsid,
    },
    Format {
        name: "record-key",
        accepts: is_record_key,
    },
    Format {
        name: "tid",
        accepts: |text| text.parse::<Tid>().is_ok(),
    },
    Format {
        name: "uri",
        accepts: is_uri,
    },
];

/// The format with this name.
pub(super) fn find(name: &str) -> Option<Format> {
    FORMATS.into_iter().find(|format| format.name == name)
}

fn is_at_uri(text: &str) -> bool {
    text.parse::<AtUri>().is_ok()
}

/// The syntax of a CID in any encoding, which is wider than what a link takes.
/// A version 0 identifier, `Qm` and 44 more characters, is refused.
pub(super) fn is_cid(text: &str) -> bool {
    (8..=256).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+=".contains(&byte))
        && !(text.len() == 46 && text.starts_with("Qm"))
}

/// The common ground of RFC 3339, ISO 8601 and the HTML datetime.
fn is_datetime(text: &str) -> bool {
    text.as_bytes().get(10) == Some(&b'T')
        && !text.ends_with('z')
        && !text.ends_with("-00:00")
        // HTML has no leap second.
        && text.get(17..19) != Some("60")
        && rfc3339::parse(text, Separator::Rfc3339Abnf, LeapSecond::MonthEnd)
            .is_ok_and(|(seconds, _)| seconds >= YEAR_ZERO)
}

/// A well-formed language tag. The protocol writes the language itself in two
/// or three lowercase letters.
pub(super) fn is_language(text: &str) -> bool {
    langtag::parse(text).is_ok_and(|tag| {
        tag.primary_language().is_none_or(|language| {
            matches!(language.len(), 2 | 3)
                && language.bytes().all(|byte| byte.is_ascii_lowercase())
        })
    })
}

/// A URI with a scheme and something after it, of at most 8 KiB. An AT URI
/// counts, although the colons of its DID do not follow RFC 3986.
fn is_uri(text: &str) -> bool {
    text.len() <= 8192
        && (is_at_uri(text)
            || parse_uri(text).is_ok_and(|uri| {
                uri.scheme()
                    .is_some_and(|scheme| text.len() > scheme.len() + 1)
            }))
}
