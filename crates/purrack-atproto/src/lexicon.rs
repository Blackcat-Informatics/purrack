// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Lexicons: loading schemas that the caller supplies, and validating records.
//!
//! A [`Catalog`] holds the Lexicons. It fetches nothing. What it does not hold
//! is named in the [`Report`] of a validation, so the caller decides whether a
//! record with unknown types is acceptable.

mod error;
mod format;
mod schema;
mod validate;

use core::fmt;
use std::collections::BTreeMap;

use crate::cid::Cid;
use crate::data::{Data, Object};
use crate::syntax::{Nsid, SyntaxError};
use schema::Definition;

pub use error::{LexiconError, ValidationError, Violation};
pub use validate::Report;

/// The name of one definition: a Lexicon and a name within it.
///
/// Its text is the NSID alone for the definition `main`, and `nsid#name` for
/// any other.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeRef {
    lexicon: Nsid,
    name: String,
}

const MAIN: &str = "main";

impl TypeRef {
    /// The definition `main` of a Lexicon.
    #[must_use]
    pub fn main(lexicon: Nsid) -> Self {
        Self {
            lexicon,
            name: MAIN.to_owned(),
        }
    }

    /// The Lexicon.
    #[must_use]
    pub const fn lexicon(&self) -> &Nsid {
        &self.lexicon
    }

    /// The name within the Lexicon.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read a reference in the schema `base`, where `#name` is local.
    fn in_schema(text: &str, base: &Nsid) -> Result<Self, SyntaxError> {
        let expected = SyntaxError {
            expected: "a reference to a definition",
        };
        let (lexicon, name) = text.split_once('#').unwrap_or((text, MAIN));
        let lexicon = match lexicon {
            "" => base.clone(),
            nsid => Nsid::new(nsid).ok().ok_or(expected)?,
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        {
            return Err(expected);
        }
        Ok(Self {
            lexicon,
            name: name.to_owned(),
        })
    }

    /// Read the value of `$type`, which spells `main` as the bare NSID and is
    /// never local.
    fn in_data(text: &str) -> Option<Self> {
        let nsid = text
            .split('#')
            .next()
            .and_then(|nsid| Nsid::new(nsid).ok())?;
        Self::in_schema(text, &nsid)
            .ok()
            .filter(|_| !text.ends_with("#main"))
    }
}

impl fmt::Display for TypeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.name == MAIN {
            self.lexicon.fmt(f)
        } else {
            write!(f, "{}#{}", self.lexicon, self.name)
        }
    }
}

/// The Lexicons that validation may use, each pinned to one version.
///
/// The version of a Lexicon is the content identifier of its document. The
/// record that publishes a Lexicon also has the field `$type`, so a document
/// without that field has another version than the record.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    lexicons: BTreeMap<Nsid, Lexicon>,
}

#[derive(Clone, Debug)]
struct Lexicon {
    version: Cid,
    definitions: BTreeMap<String, Definition>,
}

impl Catalog {
    /// Add the Lexicon in `document`, whose version must be `version`. Return
    /// its name.
    ///
    /// A caller that trusts the document passes `&document.cid()`. The schemas
    /// are checked now. The definitions that they refer to are looked up during
    /// validation, so Lexicons can arrive in any order.
    ///
    /// # Errors
    /// [`LexiconError`] if the document has another version or is no valid
    /// Lexicon, or if the catalog holds another version of it. The catalog is
    /// then unchanged.
    pub fn insert(&mut self, version: &Cid, document: &Object) -> Result<Nsid, LexiconError> {
        if document.cid() != *version {
            return Err(LexiconError::new("the document is not the pinned version"));
        }
        let (id, definitions) = schema::read_document(document)?;
        if self.version(&id).is_some_and(|held| held != version) {
            return Err(LexiconError::new("the catalog holds another version"));
        }
        self.lexicons.insert(
            id.clone(),
            Lexicon {
                version: *version,
                definitions,
            },
        );
        Ok(id)
    }

    /// The version of the Lexicon `id` that this catalog holds.
    #[must_use]
    pub fn version(&self, id: &Nsid) -> Option<&Cid> {
        self.lexicons.get(id).map(|lexicon| &lexicon.version)
    }

    fn definition(&self, name: &TypeRef) -> Option<&Definition> {
        self.lexicons
            .get(&name.lexicon)?
            .definitions
            .get(&name.name)
    }
}

/// The object in `data`, unless it is a blob reference.
fn plain_object(data: &Data) -> Option<&Object> {
    match data {
        Data::Object(object) if object.blob().is_none() => Some(object),
        _ => None,
    }
}
