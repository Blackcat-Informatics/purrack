// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Enumeration of a tree, and the changes between two trees.

use core::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::Arc;

use purrack_atproto::Cid;

use super::node::{Bounds, Child};
use super::{Edit, Tree, TreeError};
use crate::blocks::Blocks;

type Key = Arc<[u8]>;

/// What stands next in the order of keys.
enum Item {
    Subtree {
        child: Child,
        layer: u8,
        low: Option<Key>,
        high: Option<Key>,
    },
    Record(Key, Cid),
}

/// The records of a tree in the order of their keys.
///
/// An error ends the enumeration.
pub struct Entries<'a> {
    blocks: &'a dyn Blocks,
    start: Vec<u8>,
    /// The items that remain, the next one last.
    items: Vec<Item>,
}

impl core::fmt::Debug for Entries<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entries").finish_non_exhaustive()
    }
}

impl<'a> Entries<'a> {
    fn new(tree: &Tree, start: &[u8], blocks: &'a dyn Blocks) -> Self {
        Self {
            blocks,
            start: start.to_vec(),
            items: vec![Item::Subtree {
                child: Child::Loaded(Arc::clone(&tree.root)),
                layer: tree.root.layer,
                low: None,
                high: None,
            }],
        }
    }

    /// Replace the subtree in front by its parts.
    fn open(&mut self) -> Result<(), TreeError> {
        let Some(Item::Subtree {
            child,
            layer,
            low,
            high,
        }) = self.items.pop()
        else {
            return Ok(());
        };
        let bounds = Bounds {
            low: low.as_deref(),
            high: high.as_deref(),
        };
        let node = child.load(self.blocks, layer, bounds)?;
        for slot in (0..=node.entries.len()).rev() {
            let entry = node.entries.get(slot);
            if let Some(entry) = entry {
                if *entry.key < *self.start {
                    break;
                }
                self.items
                    .push(Item::Record(Arc::clone(&entry.key), entry.value));
            }
            if let Some(child) = node.slot(slot) {
                let before = slot.checked_sub(1).map(|at| &node.entries[at].key);
                self.items.push(Item::Subtree {
                    child: child.clone(),
                    layer: node.layer.saturating_sub(1),
                    low: before.or(low.as_ref()).cloned(),
                    high: entry.map(|entry| &entry.key).or(high.as_ref()).cloned(),
                });
            }
        }
        Ok(())
    }

    /// The layer and the identifier of the subtree in front, if one is there.
    fn subtree(&self) -> Option<(u8, Option<Cid>)> {
        match self.items.last()? {
            Item::Subtree { child, layer, .. } => Some((*layer, child.cid())),
            Item::Record(..) => None,
        }
    }

    fn record(&self) -> Option<(&Key, Cid)> {
        match self.items.last()? {
            Item::Record(key, record) => Some((key, *record)),
            Item::Subtree { .. } => None,
        }
    }
}

impl Iterator for Entries<'_> {
    type Item = Result<(Arc<[u8]>, Cid), TreeError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.subtree().is_some() {
            if let Err(error) = self.open() {
                self.items.clear();
                return Some(Err(error));
            }
        }
        match self.items.pop()? {
            Item::Record(key, record) => Some(Ok((key, record))),
            // The loop above opened every subtree.
            Item::Subtree { .. } => None,
        }
    }
}

/// The nodes and records of a tree, each parent before its parts.
///
/// This is the order of a CAR file that a reader can check without a copy of all
/// blocks. A record under two keys comes twice. An error ends the enumeration.
#[derive(Debug)]
pub struct Contents<'a>(Entries<'a>);

impl Iterator for Contents<'_> {
    type Item = Result<Cid, TreeError>;

    fn next(&mut self) -> Option<Self::Item> {
        let Some((_, cid)) = self.0.subtree() else {
            let (_, record) = self.0.record()?;
            self.0.items.pop();
            return Some(Ok(record));
        };
        let opened = self.0.open().and(cid.ok_or(TreeError::Unsaved));
        if opened.is_err() {
            self.0.items.clear();
        }
        Some(opened)
    }
}

/// The nodes and the records of a tree. One block can be both.
#[derive(Debug, Default)]
pub(crate) struct Parts {
    pub(crate) nodes: BTreeSet<Cid>,
    pub(crate) records: BTreeSet<Cid>,
}

/// A change at one key: a creation, an update or a deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The key.
    pub key: Arc<[u8]>,
    /// The record before, or `None` for a creation.
    pub before: Option<Cid>,
    /// The record after, or `None` for a deletion.
    pub after: Option<Cid>,
}

impl Change {
    /// The change that undoes this one.
    #[must_use]
    pub fn inverse(self) -> Self {
        Self {
            key: self.key,
            before: self.after,
            after: self.before,
        }
    }
}

impl Tree {
    /// The records from the first key that is not below `start`, in order.
    #[must_use]
    pub fn entries<'a>(&self, start: &[u8], blocks: &'a dyn Blocks) -> Entries<'a> {
        Entries::new(self, start, blocks)
    }

    /// The identifiers of all nodes and records, each parent before its parts.
    /// The tree must be saved.
    #[must_use]
    pub fn contents<'a>(&self, blocks: &'a dyn Blocks) -> Contents<'a> {
        Contents(Entries::new(self, &[], blocks))
    }

    /// The nodes and the records of this tree apart, without the subtrees whose top
    /// node `known` accepts. The nodes on both edges of such a subtree are still
    /// checked against the bounds of its place. No record is read.
    pub(crate) fn parts(
        &self,
        blocks: &dyn Blocks,
        known: &dyn Fn(&Cid) -> bool,
    ) -> Result<Parts, TreeError> {
        let mut parts = Parts::default();
        let mut rest = Entries::new(self, &[], blocks);
        loop {
            match rest.items.last() {
                Some(Item::Subtree {
                    child,
                    layer,
                    low,
                    high,
                }) => {
                    let cid = child.cid().ok_or(TreeError::Unsaved)?;
                    if known(&cid) {
                        // Its records are held already. Its keys must still lie
                        // within the bounds that this tree gives it, which only the
                        // two edges of the subtree can show.
                        let bounds = Bounds {
                            low: low.as_deref(),
                            high: high.as_deref(),
                        };
                        // The parent of a subtree is one layer above it.
                        let parent = layer.saturating_add(1);
                        let edit = Edit {
                            blocks,
                            key: &[],
                            layer: 0,
                        };
                        edit.check_edge(parent, child, bounds, false)?;
                        edit.check_edge(parent, child, bounds, true)?;
                        rest.items.pop();
                    } else {
                        rest.open()?;
                        parts.nodes.insert(cid);
                    }
                }
                Some(Item::Record(..)) => {
                    if let Some(Item::Record(_, record)) = rest.items.pop() {
                        parts.records.insert(record);
                    }
                }
                None => return Ok(parts),
            }
        }
    }

    /// The changes from this tree to `after`, in the order of keys.
    ///
    /// Equal subtrees are skipped, so the work follows the difference if both
    /// trees are saved.
    ///
    /// # Errors
    /// [`TreeError`] if a node that differs is missing or not valid.
    pub fn changes(&self, after: &Self, blocks: &dyn Blocks) -> Result<Vec<Change>, TreeError> {
        let mut changes = Vec::new();
        let mut old = Entries::new(self, &[], blocks);
        let mut new = Entries::new(after, &[], blocks);
        loop {
            match (old.subtree(), new.subtree()) {
                (Some((_, Some(a))), Some((_, Some(b)))) if a == b => {
                    old.items.pop();
                    new.items.pop();
                    continue;
                }
                // Open the higher one first, because the lower can be a part.
                (Some((a, _)), Some((b, _))) => {
                    if a >= b {
                        old.open()?;
                    }
                    if b >= a {
                        new.open()?;
                    }
                    continue;
                }
                (Some(_), None) => {
                    old.open()?;
                    continue;
                }
                (None, Some(_)) => {
                    new.open()?;
                    continue;
                }
                (None, None) => {}
            }
            let (key, before, after) = match (old.record(), new.record()) {
                (None, None) => return Ok(changes),
                (Some((key, a)), None) => (key, Some(a), None),
                (None, Some((key, b))) => (key, None, Some(b)),
                (Some((old_key, a)), Some((new_key, b))) => match old_key.cmp(new_key) {
                    Ordering::Less => (old_key, Some(a), None),
                    Ordering::Greater => (new_key, None, Some(b)),
                    Ordering::Equal => (old_key, Some(a), Some(b)),
                },
            };
            let key = Arc::clone(key);
            if before.is_some() {
                old.items.pop();
            }
            if after.is_some() {
                new.items.pop();
            }
            if before != after {
                changes.push(Change { key, before, after });
            }
        }
    }

    /// Make `changes`, each at a key of its own, in any order.
    ///
    /// To verify a slice, apply the [`inverse`](Change::inverse) of each stated
    /// change to its tree. The changes are true and complete if the result has
    /// the identifier of the tree before.
    ///
    /// # Errors
    /// [`TreeError::Conflict`] if a key does not hold what its change starts
    /// from or has two changes, and other [`TreeError`]s if a node is missing or not valid. The
    /// tree then stays as it was.
    pub fn apply(
        &mut self,
        changes: impl IntoIterator<Item = Change>,
        blocks: &dyn Blocks,
    ) -> Result<(), TreeError> {
        let mut tree = self.clone();
        let mut keys = BTreeSet::new();
        for change in changes {
            // Two changes at one key can state a record that no tree had.
            if !keys.insert(Arc::clone(&change.key)) {
                return Err(TreeError::Conflict);
            }
            let before = match change.after {
                Some(record) => tree.insert(&change.key, record, blocks)?,
                None => tree.remove(&change.key, blocks)?,
            };
            if before != change.before {
                return Err(TreeError::Conflict);
            }
        }
        *self = tree;
        Ok(())
    }
}
