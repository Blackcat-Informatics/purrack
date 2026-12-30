// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository, kept up to date from the slices of its commits.

use std::collections::BTreeMap;
use std::io::Read;

use purrack_atproto::{Cid, Tid};
use purrdf_gts::v2::RdfFold;

use crate::car::Limits;
use crate::commit::{Commit, CommitError};
use crate::projection::{LabelToken, ProjectionError, Vocabulary, hidden_by_labels, project_views};
use crate::repository::{Repository, RepositoryError, Slice};
use crate::tree::Change;
use crate::view::{Contents, RecordView};

/// A request needs a revision that the follower has not applied yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Behind {
    /// The revision of the last commit applied in full.
    pub applied: Tid,
    /// The revision that the request needs.
    pub required: Tid,
}

impl core::fmt::Display for Behind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the applied revision {} is behind the required {}",
            self.applied, self.required
        )
    }
}

impl core::error::Error for Behind {}

/// The records of the last commit that was applied in full.
///
/// It starts from a whole repository and goes on with one slice for each later commit, so
/// a commit costs the reading of its changed records and not of the others. Its records
/// and datasets are those that a [`Repository`] read at the same commit gives.
///
/// Every record stays in memory. The follower keeps no dataset: each one is built from the
/// records when it is asked for, so it follows the audience and the labels given then.
#[derive(Clone, Debug)]
pub struct Follower {
    commit: Commit,
    /// The views by path. Each names the commit at which it was read.
    views: BTreeMap<String, RecordView>,
}

impl Follower {
    /// Start from a repository as it was read.
    ///
    /// The signature is not checked: call [`Commit::verify`] first. The tree must be that
    /// of the commit, as [`Repository::read`] gives it.
    ///
    /// # Errors
    /// As [`Repository::records`].
    pub fn new(repository: &Repository) -> Result<Self, RepositoryError> {
        let views = repository.records()?.into_iter();
        Ok(Self {
            commit: repository.commit.clone(),
            views: views.map(|view| (view.path.clone(), view)).collect(),
        })
    }

    /// The last commit that was applied in full. A caller that needs a later revision
    /// compares this one with the head that it knows.
    #[must_use]
    pub const fn commit(&self) -> &Commit {
        &self.commit
    }

    /// Apply the slice of a later commit, or refuse it and change nothing.
    ///
    /// `changes` must be exactly those between the applied tree and the tree of the new
    /// commit, as for [`Slice::read`]. So a slice cannot leave out a change or a record,
    /// and one that follows another tree is refused.
    ///
    /// `accept` decides about the new commit, after the checks of its slice. It is where
    /// the caller calls [`Commit::verify`].
    ///
    /// # Errors
    /// [`RepositoryError`] as for [`Slice::read`], for a commit of another account, for one
    /// whose revision is not later than the applied one, and with the error of `accept`.
    pub fn apply(
        &mut self,
        source: impl Read,
        limits: Limits,
        changes: &[Change],
        accept: impl FnOnce(&Commit) -> Result<(), CommitError>,
    ) -> Result<(), RepositoryError> {
        let applied = self.commit.content();
        let slice = Slice::read(source, limits, &applied.data, changes)?;
        let content = slice.commit.content();
        if content.did != applied.did {
            return Err(CommitError::OtherAccount.into());
        }
        if content.rev <= applied.rev {
            return Err(RepositoryError::Stale(content.rev));
        }
        accept(&slice.commit)?;
        let mut contents = Contents::default();
        let mut updates = Vec::with_capacity(changes.len());
        for change in changes {
            let read = |record: Cid| {
                RecordView::read(
                    &slice.commit,
                    &change.key,
                    record,
                    &slice.blocks,
                    &mut contents,
                )
            };
            updates.push((&change.key, change.after.map(read).transpose()?));
        }
        // Nothing below can fail, so a refused slice leaves the records as they were.
        for (key, view) in updates {
            match view {
                Some(view) => {
                    self.views.insert(view.path.clone(), view);
                }
                None => {
                    // The check of the slice read each key as a path, which is text.
                    self.views.remove(&*String::from_utf8_lossy(key));
                }
            }
        }
        self.commit = slice.commit;
        Ok(())
    }

    /// The follower, if the applied commit is at `required` or later.
    ///
    /// A request for the current revision names the revision that it needs, and it is
    /// refused with [`Behind`] until a slice that reaches that revision is applied. The
    /// caller waits by applying the slices it has, and asks again.
    ///
    /// # Errors
    /// [`Behind`] if the applied revision is earlier than `required`.
    pub fn at_least(&self, required: Tid) -> Result<&Self, Behind> {
        let applied = self.commit.content().rev;
        if applied < required {
            return Err(Behind { applied, required });
        }
        Ok(self)
    }

    /// Whether the applied commit and every record of this follower are those that a read
    /// of `snapshot` gives.
    ///
    /// The snapshot is read from its own blocks, so the check does not depend on the slices
    /// that the follower applied. A follower that applied every slice up to the commit of
    /// the snapshot agrees with it. A follower behind it does not, whatever it holds.
    /// The signature of the commit is not checked: call [`Commit::verify`] first.
    ///
    /// # Errors
    /// [`RepositoryError`] as for [`Repository::records`], for any snapshot, also one of
    /// another commit. An unreadable snapshot is an error, not a disagreement.
    pub fn agrees_with(&self, snapshot: &Repository) -> Result<bool, RepositoryError> {
        let records = snapshot.records()?;
        if snapshot.commit.cid() != self.commit.cid() {
            return Ok(false);
        }
        Ok(self.records().eq(records))
    }

    /// The records at the applied commit, in the order of their paths, as
    /// [`Repository::records`] gives them.
    pub fn records(&self) -> impl Iterator<Item = RecordView> + '_ {
        let content = self.commit.content();
        self.views.values().map(|view| RecordView {
            revision: content.rev,
            commit: *self.commit.cid(),
            tree_root: content.data,
            ..view.clone()
        })
    }

    /// The dataset that [`Repository::project_selected`] gives at the applied commit.
    ///
    /// # Errors
    /// [`ProjectionError`] if the vocabulary is not usable or the dataset cannot grow.
    pub fn project_selected(
        &self,
        vocabulary: &Vocabulary<'_>,
        audience: impl Fn(&RecordView) -> bool,
    ) -> Result<RdfFold, ProjectionError> {
        project_views(&self.commit, vocabulary, self.records().filter(audience))
    }

    /// The dataset that [`Repository::project_visible`] gives at the applied commit.
    ///
    /// # Errors
    /// [`ProjectionError::Labels`] if two current tokens tie, and otherwise as
    /// [`project_selected`](Self::project_selected).
    pub fn project_visible(
        &self,
        vocabulary: &Vocabulary<'_>,
        labels: &[LabelToken<'_>],
        observed: i64,
    ) -> Result<RdfFold, ProjectionError> {
        let hidden = hidden_by_labels(labels, observed).map_err(ProjectionError::Labels)?;
        self.project_selected(vocabulary, |view| !hidden.contains(view.path.as_str()))
    }
}
