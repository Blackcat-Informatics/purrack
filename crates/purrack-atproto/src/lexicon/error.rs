// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The refusals of Lexicon loading and validation, with their place.

use core::fmt;

use purrdf_lex::json_pointer::push_token;

use super::TypeRef;

/// The steps from the document to a value, innermost first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Place(Vec<String>);

impl Place {
    fn pointer(&self) -> String {
        let mut out = String::new();
        for step in self.0.iter().rev() {
            push_token(&mut out, step);
        }
        out
    }
}

/// Why a document is not a Lexicon that can be loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LexiconError {
    place: Place,
    problem: &'static str,
}

impl LexiconError {
    pub(super) fn new(problem: &'static str) -> Self {
        Self {
            place: Place::default(),
            problem,
        }
    }

    pub(super) fn within(mut self, step: impl Into<String>) -> Self {
        self.place.0.push(step.into());
        self
    }

    /// The JSON pointer of the refused part of the document.
    #[must_use]
    pub fn pointer(&self) -> String {
        self.place.pointer()
    }

    /// What is wrong there.
    #[must_use]
    pub const fn problem(&self) -> &'static str {
        self.problem
    }
}

impl fmt::Display for LexiconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lexicon at {:?}: {}", self.pointer(), self.problem)
    }
}

impl core::error::Error for LexiconError {}

/// The rule that a value breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// The value is not of this type.
    Type(&'static str),
    /// A required field is absent.
    Missing,
    /// The value is not the constant or none of the listed values.
    NotListed,
    /// An integer is outside its range.
    Range,
    /// Text or bytes are too short or too long, or an array has too few or too
    /// many items.
    Length,
    /// Text has too few or too many grapheme clusters.
    Graphemes,
    /// Text does not follow this string format.
    Format(&'static str),
    /// The content type of a blob is not accepted.
    MimeType,
    /// A blob is too large.
    BlobSize,
    /// `$type` is absent, malformed or not the expected type.
    TypeName,
    /// The type of a value is not in a closed union.
    ClosedUnion,
    /// The record key does not have the form that the collection requires.
    RecordKey,
    /// The schema refers to this definition, which cannot stand there.
    Definition(TypeRef),
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Type(name) => write!(f, "the value is not of type {name}"),
            Self::Missing => f.write_str("the required field is absent"),
            Self::NotListed => f.write_str("the value is not one of those listed"),
            Self::Range => f.write_str("the integer is out of range"),
            Self::Length => f.write_str("the length is out of range"),
            Self::Graphemes => f.write_str("the number of grapheme clusters is out of range"),
            Self::Format(name) => write!(f, "the text is not of format {name}"),
            Self::MimeType => f.write_str("the content type is not accepted"),
            Self::BlobSize => f.write_str("the blob is too large"),
            Self::TypeName => f.write_str("$type does not name the expected type"),
            Self::ClosedUnion => f.write_str("the type is not in the closed union"),
            Self::RecordKey => f.write_str("the record key does not have the required form"),
            Self::Definition(name) => write!(f, "the definition {name} cannot stand here"),
        }
    }
}

/// Why a record does not follow its Lexicon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    place: Place,
    violation: Violation,
}

impl ValidationError {
    pub(super) fn within(mut self, step: impl Into<String>) -> Self {
        self.place.0.push(step.into());
        self
    }

    /// The JSON pointer of the refused value.
    #[must_use]
    pub fn pointer(&self) -> String {
        self.place.pointer()
    }

    /// The rule that the value breaks.
    #[must_use]
    pub const fn violation(&self) -> &Violation {
        &self.violation
    }
}

impl From<Violation> for ValidationError {
    fn from(violation: Violation) -> Self {
        Self {
            place: Place::default(),
            violation,
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "record at {:?}: {}", self.pointer(), self.violation)
    }
}

impl core::error::Error for ValidationError {}
