// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The loss record of a refused N3 Patch.
//!
//! An N3 Patch has no form for a triple term. A patch that would carry one is refused before
//! it is sent, and the refusal is recorded as a loss of the pair from the RDF 1.2 dataset to
//! the Solid N3 Patch target. That pair is caller-owned: it exists only in the profile that
//! [`solid_profile`] returns, and the builtin `PurRDF` profile does not register it.

use std::borrow::Cow;

use purrdf_core::loss::{
    LossDefinition, LossEntry, LossLedger, LossProfile, LossProfileError, LossSite, LossSubject,
};

use crate::patch::PatchError;

/// The source representation: the RDF 1.2 dataset that a caller writes.
pub const SOURCE: &str = "rdf-1.2-dataset";

/// The caller-owned target: a Solid N3 Patch body.
pub const SOLID_PATCH: &str = "solid-n3-patch";

/// The code of a triple term refused before an N3 Patch is sent.
pub const TRIPLE_TERM_REFUSED: &str = "rdf12-triple-term-n3-patch-rejected";

/// The registered meaning of [`TRIPLE_TERM_REFUSED`] for [`SOURCE`] and [`SOLID_PATCH`].
pub const TRIPLE_TERM_MEANING: &str =
    "An N3 Patch has no form for a triple term, so the patch is refused before it is sent.";

/// The builtin `PurRDF` profile extended with the Solid N3 Patch pair.
///
/// The builtin pairs keep their meanings, so a Turtle or JSON-LD code registered by `PurRDF`
/// stays available through the same profile.
///
/// # Errors
/// [`LossProfileError`] if the builtin profile already gives [`TRIPLE_TERM_REFUSED`] a
/// different meaning for this pair.
pub fn solid_profile() -> Result<LossProfile, LossProfileError> {
    LossProfile::builtin().extend([LossDefinition {
        from: Cow::Borrowed(SOURCE),
        to: Cow::Borrowed(SOLID_PATCH),
        code: Cow::Borrowed(TRIPLE_TERM_REFUSED),
        description: Cow::Borrowed(TRIPLE_TERM_MEANING),
    }])
}

/// The loss ledger of a refused patch, or `None` when the refusal is not a loss.
///
/// Only [`PatchError::TripleTerm`] is a loss: the other refusals concern the syntax of the
/// patch rather than what the target can represent, and they record no code.
#[must_use]
pub fn refusal_ledger(error: &PatchError) -> Option<LossLedger> {
    match error {
        PatchError::TripleTerm => {
            let mut ledger = LossLedger::default();
            ledger.record(LossEntry {
                code: Cow::Borrowed(TRIPLE_TERM_REFUSED),
                from: Cow::Borrowed(SOURCE),
                to: Cow::Borrowed(SOLID_PATCH),
                note: Cow::Borrowed(TRIPLE_TERM_MEANING),
                site: LossSite::default(),
                subject: LossSubject::default(),
                detail: Vec::new(),
            });
            Some(ledger)
        }
        PatchError::BlankNode { .. }
        | PatchError::UnboundVariable { .. }
        | PatchError::Iri { .. }
        | PatchError::Subject { .. } => None,
    }
}
