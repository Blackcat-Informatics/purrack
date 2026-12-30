// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The loss records of writes that a triple term would make lossy.
//!
//! Turtle, JSON-LD and N3 Patch have no form for a triple term in this crate's writes. A graph
//! or patch that carries one is refused before its request exists, and the refusal is recorded
//! as a loss of the pair from the RDF 1.2 dataset to the Solid target of that format. Each
//! pair is caller-owned: it exists only in the profile that [`solid_profile`] returns, and the
//! builtin `PurRDF` profile does not register it.

use std::borrow::Cow;

use purrdf_core::loss::{
    LossDefinition, LossEntry, LossLedger, LossProfile, LossProfileError, LossSite, LossSubject,
};

use crate::patch::PatchError;
use crate::request::Format;

/// The source representation: the RDF 1.2 dataset that a caller writes.
pub const SOURCE: &str = "rdf-1.2-dataset";

/// The caller-owned target of a Turtle body.
pub const SOLID_TURTLE: &str = "solid-turtle";

/// The caller-owned target of a JSON-LD body.
pub const SOLID_JSON_LD: &str = "solid-json-ld";

/// The caller-owned target of an N3 Patch body.
pub const SOLID_PATCH: &str = "solid-n3-patch";

/// The code of a triple term refused before a Turtle body is sent.
pub const TRIPLE_TERM_TURTLE: &str = "rdf12-triple-term-turtle-rejected";

/// The code of a triple term refused before a JSON-LD body is sent.
pub const TRIPLE_TERM_JSON_LD: &str = "rdf12-triple-term-json-ld-rejected";

/// The code of a triple term refused before an N3 Patch is sent.
pub const TRIPLE_TERM_REFUSED: &str = "rdf12-triple-term-n3-patch-rejected";

/// The caller-owned target of a format.
#[must_use]
pub const fn target(format: Format) -> &'static str {
    match format {
        Format::Turtle => SOLID_TURTLE,
        Format::JsonLd => SOLID_JSON_LD,
        Format::N3Patch => SOLID_PATCH,
    }
}

/// The code of a triple term refused for a format.
#[must_use]
pub const fn code(format: Format) -> &'static str {
    match format {
        Format::Turtle => TRIPLE_TERM_TURTLE,
        Format::JsonLd => TRIPLE_TERM_JSON_LD,
        Format::N3Patch => TRIPLE_TERM_REFUSED,
    }
}

/// The registered meaning of the code of a format, for its pair.
const fn meaning(format: Format) -> &'static str {
    match format {
        Format::Turtle => {
            "Turtle has no form for a triple term in this write, so the graph is refused before it is sent."
        }
        Format::JsonLd => {
            "JSON-LD has no form for a triple term in this write, so the graph is refused before it is sent."
        }
        Format::N3Patch => {
            "An N3 Patch has no form for a triple term, so the patch is refused before it is sent."
        }
    }
}

/// The builtin `PurRDF` profile extended with the Solid pair of every format.
///
/// The builtin pairs keep their meanings, so a Turtle or JSON-LD code registered by `PurRDF`
/// stays available through the same profile.
///
/// # Errors
/// [`LossProfileError`] if the builtin profile already gives one of these codes a different
/// meaning for its pair.
pub fn solid_profile() -> Result<LossProfile, LossProfileError> {
    let definitions = Format::ALL.map(|format| LossDefinition {
        from: Cow::Borrowed(SOURCE),
        to: Cow::Borrowed(target(format)),
        code: Cow::Borrowed(code(format)),
        description: Cow::Borrowed(meaning(format)),
    });
    LossProfile::builtin().extend(definitions)
}

/// The loss ledger of a triple term refused for `format`.
#[must_use]
pub fn triple_term_ledger(format: Format) -> LossLedger {
    let mut ledger = LossLedger::default();
    ledger.record(LossEntry {
        code: Cow::Borrowed(code(format)),
        from: Cow::Borrowed(SOURCE),
        to: Cow::Borrowed(target(format)),
        note: Cow::Borrowed(meaning(format)),
        site: LossSite::default(),
        subject: LossSubject::default(),
        detail: Vec::new(),
    });
    ledger
}

/// The loss ledger of a refusal of `error` for `format`, or `None` when the refusal is not a
/// loss.
///
/// Only [`PatchError::TripleTerm`] is a loss: the other refusals concern the syntax of the
/// write rather than what the target can represent, and they record no code.
#[must_use]
pub fn refusal_ledger(format: Format, error: &PatchError) -> Option<LossLedger> {
    match error {
        PatchError::TripleTerm => Some(triple_term_ledger(format)),
        PatchError::BlankNode { .. }
        | PatchError::UnboundVariable { .. }
        | PatchError::Iri { .. }
        | PatchError::Prefix { .. }
        | PatchError::Text { .. }
        | PatchError::Position { .. }
        | PatchError::Subject { .. } => None,
    }
}
