// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The outcome of every record of a snapshot, for a caller that holds a dataset of its own.

use std::collections::BTreeMap;

use purrack_atproto::Cid;

use crate::projection::{LabelToken, ProjectionError, hidden_by_labels};
use crate::repository::Repository;
use crate::view::RecordView;

/// What became of one path of a snapshot.
///
/// A path has exactly one outcome. The first of these that applies, in the order of the
/// variants, is the outcome: a path that the snapshot does not hold is [`Omitted`], and a
/// record of a collection the caller does not map is [`Unfamiliar`] whatever the labels say.
///
/// [`Omitted`]: Outcome::Omitted
/// [`Unfamiliar`]: Outcome::Unfamiliar
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Outcome {
    /// The caller expects a path that the snapshot does not hold.
    Omitted,
    /// The collection of the record is not one that the caller's mapping reads, so the
    /// record is in no dataset that the caller builds from it.
    Unfamiliar,
    /// A current label hides the record.
    Withdrawn,
    /// The audience refuses the record.
    Withheld,
    /// The record is in the dataset, but the caller holds another content version of its
    /// path, so the caller's copy is stale.
    Stale,
    /// The record is in the dataset at its current content version.
    Projected,
}

/// The outcome of each path of a snapshot and of each path that a caller expects.
///
/// Every path in the snapshot and every expected path has one entry, so the caller can
/// account for each record that it holds or knows of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    outcomes: BTreeMap<String, Outcome>,
}

impl Coverage {
    /// The outcome of each path, in the order of the paths.
    #[must_use]
    pub const fn outcomes(&self) -> &BTreeMap<String, Outcome> {
        &self.outcomes
    }
}

impl Repository {
    /// The outcome of every record of this repository, and of every path of `expected`.
    ///
    /// `collections` are the collections that the caller's mapping reads. `labels` and
    /// `observed` decide the hidden records as [`project_visible`](Self::project_visible)
    /// does, and `audience` decides the refused ones as
    /// [`project_selected`](Self::project_selected) does. `expected` maps each path that the
    /// caller holds to the content version it holds. The dataset that a caller builds with
    /// the same decisions holds exactly the records whose outcome is [`Outcome::Projected`]
    /// or [`Outcome::Stale`]. Its audience must also refuse the records of the collections
    /// that `collections` does not name, because the projection does not refuse them itself.
    /// A record of the dataset that `expected` does not name is [`Outcome::Projected`], not a
    /// separate outcome. A caller finds the records missing from its copy by comparing the
    /// projected paths with `expected`. The signature of the commit is not checked: call
    /// [`Commit::verify`](crate::Commit::verify) first.
    ///
    /// # Errors
    /// [`ProjectionError::Repository`] if a record cannot be read, and
    /// [`ProjectionError::Labels`] if two current labels tie.
    pub fn coverage(
        &self,
        collections: &[&str],
        labels: &[LabelToken<'_>],
        observed: i64,
        audience: impl Fn(&RecordView) -> bool,
        expected: &BTreeMap<String, Cid>,
    ) -> Result<Coverage, ProjectionError> {
        let hidden = hidden_by_labels(labels, observed).map_err(ProjectionError::Labels)?;
        let mut outcomes = BTreeMap::new();
        for view in self.records()? {
            let known = view
                .path
                .split_once('/')
                .is_some_and(|(collection, _)| collections.contains(&collection));
            let outcome = if !known {
                Outcome::Unfamiliar
            } else if hidden.contains(view.path.as_str()) {
                Outcome::Withdrawn
            } else if !audience(&view) {
                Outcome::Withheld
            } else if expected
                .get(&view.path)
                .is_some_and(|held| *held != view.record)
            {
                Outcome::Stale
            } else {
                Outcome::Projected
            };
            outcomes.insert(view.path, outcome);
        }
        for path in expected.keys() {
            outcomes.entry(path.clone()).or_insert(Outcome::Omitted);
        }
        Ok(Coverage { outcomes })
    }
}
