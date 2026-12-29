// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The Merkle Search Tree of a repository.

mod diff;
mod node;

use core::fmt;
use std::sync::Arc;

use purrack_atproto::{Cid, Codec, DataError};

pub(crate) use self::diff::Parts;
pub use self::diff::{Change, Contents, Entries};
use self::node::{Bounds, Child, Entry, Node};
use crate::blocks::{BlockMap, Blocks};

/// The most entries of one node. A run of this length has a chance of less than
/// one in 10^31 unless somebody searches for such keys.
pub const MAX_ENTRIES: usize = 256;

/// The longest key.
pub const MAX_KEY_BYTES: usize = 1024;

/// Why an operation on a tree fails. The tree then stays as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeError {
    /// The source lacks this block. For a proof or a slice, the question
    /// reaches beyond what it holds.
    Missing(Cid),
    /// The bytes are not those of this identifier.
    Corrupt(Cid),
    /// The block is no node of the prescribed form at its place.
    Invalid(Cid),
    /// The key is empty or longer than [`MAX_KEY_BYTES`].
    Key,
    /// A node would hold more than [`MAX_ENTRIES`] entries.
    TooWide,
    /// The tree has nodes without an identifier.
    Unsaved,
    /// A change does not start from the record that the tree holds.
    Conflict,
    /// A node cannot be encoded.
    Data(DataError),
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(cid) => write!(f, "the block {cid} is missing"),
            Self::Corrupt(cid) => write!(f, "the bytes of the block {cid} differ"),
            Self::Invalid(cid) => write!(f, "the block {cid} is no valid node here"),
            Self::Key => write!(f, "a key has 1 to {MAX_KEY_BYTES} bytes"),
            Self::TooWide => write!(f, "a node has at most {MAX_ENTRIES} entries"),
            Self::Unsaved => f.write_str("the tree has changes that are not saved"),
            Self::Conflict => f.write_str("the change does not fit the tree"),
            Self::Data(_) => f.write_str("a node cannot be encoded"),
        }
    }
}

impl core::error::Error for TreeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DataError> for TreeError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

/// The layer of `key`: half the number of leading zero bits of its SHA-256.
#[must_use]
pub fn depth(key: &[u8]) -> u8 {
    // The codec does not enter the digest.
    let cid = Cid::of(Codec::Raw, key);
    let mut zeros = 0;
    for byte in cid.digest() {
        zeros += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    // At most 128.
    (zeros / 2).to_le_bytes()[0]
}

/// A map from keys to records, whose shape follows from its content alone.
///
/// Nodes are read from a source of blocks when they are needed, so a tree can be
/// larger than memory, and a source can hold a part of it. A question that needs
/// an absent block fails with [`TreeError::Missing`] and never reads as an
/// absent key. A clone shares its nodes.
#[derive(Clone, Debug)]
pub struct Tree {
    root: Arc<Node>,
}

impl Default for Tree {
    /// The empty tree.
    fn default() -> Self {
        Self {
            root: Arc::new(Node::new(0, None, Vec::new())),
        }
    }
}

impl Tree {
    /// The tree whose top node is `root`. Only this node is read now.
    ///
    /// # Errors
    /// [`TreeError`] if the node is missing or not valid.
    pub fn open(root: &Cid, blocks: &dyn Blocks) -> Result<Self, TreeError> {
        let root = Node::load(blocks, root, None, Bounds::default())?;
        Ok(Self {
            root: Arc::new(root),
        })
    }

    /// Give every new node an identifier and add its bytes to `out`. Return the
    /// identifier of the top node.
    ///
    /// # Errors
    /// [`TreeError::Data`] if a node cannot be encoded.
    pub fn save(&mut self, out: &mut BlockMap) -> Result<Cid, TreeError> {
        let (root, cid) = Node::save(&self.root, out)?;
        self.root = root;
        Ok(cid)
    }

    /// The record under `key`.
    ///
    /// Over the blocks of a [`proof`](Self::proof), this verifies that the key
    /// has this record or none.
    ///
    /// # Errors
    /// [`TreeError`] if a node on the way is missing or not valid.
    pub fn get(&self, key: &[u8], blocks: &dyn Blocks) -> Result<Option<Cid>, TreeError> {
        let mut found = None;
        self.descend(key, false, blocks, |node, at| {
            found = at.ok().map(|at| node.entries[at].value);
            Ok(())
        })?;
        Ok(found)
    }

    /// The identifiers of the nodes that prove what `key` holds.
    ///
    /// They also hold the neighbours of the key, which the inversion of a change
    /// at `key` needs, a deletion included. The tree must be saved.
    ///
    /// # Errors
    /// [`TreeError`] if a node is missing or not valid.
    pub fn proof(&self, key: &[u8], blocks: &dyn Blocks) -> Result<Vec<Cid>, TreeError> {
        let mut nodes = Vec::new();
        if self.root.cid.is_none() {
            return Err(TreeError::Unsaved);
        }
        self.descend(key, true, blocks, |node, at| {
            nodes.extend(node.cid);
            let Ok(at) = at else { return Ok(()) };
            // The last keys before this one, and the first after it.
            for (slot, last) in [(at, true), (at + 1, false)] {
                let mut next = node.slot(slot).cloned();
                let mut layer = node.layer;
                while let Some(child) = next {
                    layer = layer.saturating_sub(1);
                    let inner = child.load(blocks, layer, Bounds::default())?;
                    nodes.extend(inner.cid);
                    let slot = if last { inner.entries.len() } else { 0 };
                    next = inner.slot(slot).cloned();
                }
            }
            Ok(())
        })?;
        Ok(nodes)
    }

    /// Visit the nodes from the top to the one where `key` is, or would be. With
    /// `below`, go on through the nodes that an insertion of `key` would split.
    fn descend(
        &self,
        key: &[u8],
        below: bool,
        blocks: &dyn Blocks,
        mut visit: impl FnMut(&Node, Result<usize, usize>) -> Result<(), TreeError>,
    ) -> Result<(), TreeError> {
        let layer = check(key)?;
        let mut node = Arc::clone(&self.root);
        let (mut low, mut high) = (None, None);
        loop {
            let at = node.find(key);
            visit(&node, at)?;
            let Err(slot) = at else { return Ok(()) };
            let Some(child) = node.slot(slot).filter(|_| below || node.layer > layer) else {
                return Ok(());
            };
            if let Some(before) = slot.checked_sub(1) {
                low = Some(Arc::clone(&node.entries[before].key));
            }
            if let Some(after) = node.entries.get(slot) {
                high = Some(Arc::clone(&after.key));
            }
            let bounds = Bounds {
                low: low.as_deref(),
                high: high.as_deref(),
            };
            node = child.load(blocks, node.layer.saturating_sub(1), bounds)?;
        }
    }

    /// Put `record` under `key` and return the record that it replaces.
    ///
    /// # Errors
    /// [`TreeError`] if a node is missing or not valid, or for a wrong key.
    pub fn insert(
        &mut self,
        key: &[u8],
        record: Cid,
        blocks: &dyn Blocks,
    ) -> Result<Option<Cid>, TreeError> {
        let layer = check(key)?;
        let edit = Edit { blocks, key, layer };
        let root = &self.root;
        let entry = |right| Entry {
            key: key.into(),
            value: record,
            right,
        };
        let (root, before) = if root.entries.is_empty() {
            (Node::new(layer, None, vec![entry(None)]), None)
        } else if layer > root.layer {
            let (left, right) = edit.split(root, Bounds::default())?;
            let raise = |child| wrap(child, root.layer + 1, layer);
            (
                Node::new(layer, raise(left), vec![entry(raise(right))]),
                None,
            )
        } else {
            edit.insert(root, record, Bounds::default())?
        };
        self.root = Arc::new(root);
        Ok(before)
    }

    /// Remove `key` and return its record.
    ///
    /// # Errors
    /// [`TreeError`] if a node is missing or not valid, or for a wrong key.
    pub fn remove(&mut self, key: &[u8], blocks: &dyn Blocks) -> Result<Option<Cid>, TreeError> {
        let layer = check(key)?;
        let edit = Edit { blocks, key, layer };
        let Some((mut root, record)) = edit.remove(&self.root, Bounds::default())? else {
            return Ok(None);
        };
        // The top node is not empty, unless the tree is.
        while root.entries.is_empty() {
            let Some(child) = root.left else {
                root = Node::new(0, None, Vec::new());
                break;
            };
            let below = child.load(blocks, root.layer.saturating_sub(1), Bounds::default())?;
            root = Arc::unwrap_or_clone(below);
        }
        self.root = Arc::new(root);
        Ok(Some(record))
    }
}

/// Check the length of `key` and return its layer.
fn check(key: &[u8]) -> Result<u8, TreeError> {
    if (1..=MAX_KEY_BYTES).contains(&key.len()) {
        Ok(depth(key))
    } else {
        Err(TreeError::Key)
    }
}

/// Put empty nodes on top of `child` for each layer from `from` to below `to`.
fn wrap(child: Option<Child>, from: u8, to: u8) -> Option<Child> {
    (from..to).fold(child, |child, layer| {
        Node::new(layer, child, Vec::new()).into_child()
    })
}

type Halves = (Option<Child>, Option<Child>);

/// A change at one key. Nodes are copied and never altered.
struct Edit<'a> {
    blocks: &'a dyn Blocks,
    key: &'a [u8],
    layer: u8,
}

impl Edit<'_> {
    fn insert(
        &self,
        node: &Node,
        record: Cid,
        bounds: Bounds<'_>,
    ) -> Result<(Node, Option<Cid>), TreeError> {
        let mut node_after = node.clone();
        let slot = match node.find(self.key) {
            Ok(at) => {
                let before = node.entries[at].value;
                if before != record {
                    node_after.entries[at].value = record;
                    node_after.cid = None;
                }
                return Ok((node_after, Some(before)));
            }
            Err(slot) => slot,
        };
        let child = node.slot(slot);
        let inner = node.bounds(slot, bounds);
        if self.layer == node.layer {
            if node.entries.len() == MAX_ENTRIES {
                return Err(TreeError::TooWide);
            }
            let (left, right) = self.split_child(child, node.layer, inner)?;
            node_after.set_slot(slot, left);
            let entry = Entry {
                key: self.key.into(),
                value: record,
                right,
            };
            node_after.entries.insert(slot, entry);
            return Ok((node_after, None));
        }
        let below = node.layer.saturating_sub(1);
        let (child, before) = if let Some(child) = child {
            let child = child.load(self.blocks, below, inner)?;
            let (child, before) = self.insert(&child, record, inner)?;
            (child.into_child(), before)
        } else {
            let entry = Entry {
                key: self.key.into(),
                value: record,
                right: None,
            };
            let leaf = Node::new(self.layer, None, vec![entry]).into_child();
            (wrap(leaf, self.layer + 1, node.layer), None)
        };
        // An unchanged subtree leaves its parents unchanged.
        if child.as_ref().and_then(Child::cid).is_none() {
            node_after.set_slot(slot, child);
        }
        Ok((node_after, before))
    }

    /// Cut the subtree `child` of a node at `layer` in two at the key.
    fn split_child(
        &self,
        child: Option<&Child>,
        layer: u8,
        bounds: Bounds<'_>,
    ) -> Result<Halves, TreeError> {
        let Some(child) = child else {
            return Ok((None, None));
        };
        let node = child.load(self.blocks, layer.saturating_sub(1), bounds)?;
        self.split(&node, bounds)
    }

    fn split(&self, node: &Node, bounds: Bounds<'_>) -> Result<Halves, TreeError> {
        // The key has a higher layer, so it is not in this node.
        let (Ok(slot) | Err(slot)) = node.find(self.key);
        let inner = node.bounds(slot, bounds);
        let (left, right) = self.split_child(node.slot(slot), node.layer, inner)?;
        let after = Node::new(node.layer, right, node.entries[slot..].to_vec());
        let mut before = Node::new(node.layer, node.left.clone(), node.entries[..slot].to_vec());
        before.set_slot(slot, left);
        Ok((before.into_child(), after.into_child()))
    }

    /// The node without the key and the record that it had, or `None` if the
    /// key is absent. The node can be left empty.
    fn remove(&self, node: &Node, bounds: Bounds<'_>) -> Result<Option<(Node, Cid)>, TreeError> {
        let mut after = node.clone();
        match node.find(self.key) {
            Ok(at) => {
                let left = (node.slot(at), node.bounds(at, bounds));
                let right = (node.slot(at + 1), node.bounds(at + 1, bounds));
                let joined = self.join(node.layer, left, right)?;
                let entry = after.entries.remove(at);
                after.set_slot(at, joined);
                Ok(Some((after, entry.value)))
            }
            Err(slot) => {
                let Some(child) = node.slot(slot).filter(|_| node.layer > self.layer) else {
                    return Ok(None);
                };
                let inner = node.bounds(slot, bounds);
                let child = child.load(self.blocks, node.layer - 1, inner)?;
                Ok(self.remove(&child, inner)?.map(|(child, record)| {
                    after.set_slot(slot, child.into_child());
                    (after, record)
                }))
            }
        }
    }

    /// Check that one edge of a subtree of a node at `layer` keeps to `bounds`: the
    /// `last` slots of its nodes against the upper bound, or else the first ones
    /// against the lower bound.
    ///
    /// Only the nodes on an edge can show that a subtree leaves that bound. No key
    /// or layer of `self` is read.
    fn check_edge(
        &self,
        mut layer: u8,
        child: &Child,
        bounds: Bounds<'_>,
        last: bool,
    ) -> Result<(), TreeError> {
        let (mut low, mut high) = (bounds.low.map(Arc::from), bounds.high.map(Arc::from));
        let mut next = Some(child.clone());
        while let Some(child) = next {
            layer = layer.saturating_sub(1);
            let bounds = Bounds {
                low: low.as_deref(),
                high: high.as_deref(),
            };
            let node = child.load(self.blocks, layer, bounds)?;
            let slot = if last { node.entries.len() } else { 0 };
            let inner = node.bounds(slot, bounds);
            (low, high) = (inner.low.map(Arc::from), inner.high.map(Arc::from));
            next = node.slot(slot).cloned();
        }
        Ok(())
    }

    /// Join two neighbouring subtrees of a node at `layer`.
    fn join(
        &self,
        layer: u8,
        left: (Option<&Child>, Bounds<'_>),
        right: (Option<&Child>, Bounds<'_>),
    ) -> Result<Option<Child>, TreeError> {
        let (a, b) = match (left.0, right.0) {
            (Some(a), Some(b)) => (a, b),
            (Some(a), None) => {
                self.check_edge(layer, a, left.1, true)?;
                return Ok(Some(a.clone()));
            }
            (None, Some(b)) => {
                self.check_edge(layer, b, right.1, false)?;
                return Ok(Some(b.clone()));
            }
            (None, None) => return Ok(None),
        };
        let below = layer.saturating_sub(1);
        let a = a.load(self.blocks, below, left.1)?;
        let b = b.load(self.blocks, below, right.1)?;
        if a.entries.len() + b.entries.len() > MAX_ENTRIES {
            return Err(TreeError::TooWide);
        }
        let last = a.entries.len();
        let joined = self.join(
            below,
            (a.slot(last), a.bounds(last, left.1)),
            (b.slot(0), b.bounds(0, right.1)),
        )?;
        let mut node = Node::new(below, a.left.clone(), a.entries.clone());
        node.set_slot(last, joined);
        node.entries.extend(b.entries.iter().cloned());
        Ok(node.into_child())
    }
}
