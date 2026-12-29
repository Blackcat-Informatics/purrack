// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! One node of a tree and its bytes.

use std::sync::Arc;

use purrack_atproto::{Cid, Codec, Data, DataError, Limits, Object};

use super::{MAX_ENTRIES, MAX_KEY_BYTES, TreeError, depth};
use crate::blocks::{BlockMap, Blocks};

/// A subtree, in memory or by its identifier alone.
#[derive(Clone, Debug)]
pub(super) enum Child {
    Stored(Cid),
    Loaded(Arc<Node>),
}

/// A key, its record and the subtree between this key and the next.
#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub(super) key: Arc<[u8]>,
    pub(super) value: Cid,
    pub(super) right: Option<Child>,
}

#[derive(Clone, Debug)]
pub(super) struct Node {
    /// The depth of the keys here. A subtree is one layer below.
    pub(super) layer: u8,
    pub(super) left: Option<Child>,
    pub(super) entries: Vec<Entry>,
    /// The identifier, unless the node is new and not saved.
    pub(super) cid: Option<Cid>,
}

/// The keys between which a subtree lies.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Bounds<'a> {
    pub(super) low: Option<&'a [u8]>,
    pub(super) high: Option<&'a [u8]>,
}

impl Child {
    pub(super) fn cid(&self) -> Option<Cid> {
        match self {
            Self::Stored(cid) => Some(*cid),
            Self::Loaded(node) => node.cid,
        }
    }

    pub(super) fn load(
        &self,
        blocks: &dyn Blocks,
        layer: u8,
        bounds: Bounds<'_>,
    ) -> Result<Arc<Node>, TreeError> {
        match self {
            Self::Loaded(node) => Ok(Arc::clone(node)),
            Self::Stored(cid) => Node::load(blocks, cid, Some(layer), bounds).map(Arc::new),
        }
    }
}

impl Node {
    /// A new node.
    pub(super) const fn new(layer: u8, left: Option<Child>, entries: Vec<Entry>) -> Self {
        Self {
            layer,
            left,
            entries,
            cid: None,
        }
    }

    /// This node as a subtree, or none if it holds nothing.
    pub(super) fn into_child(self) -> Option<Child> {
        (self.left.is_some() || !self.entries.is_empty()).then(|| Child::Loaded(Arc::new(self)))
    }

    /// Where `key` is, or the slot that it falls into.
    pub(super) fn find(&self, key: &[u8]) -> Result<usize, usize> {
        self.entries.binary_search_by(|entry| (*entry.key).cmp(key))
    }

    /// The subtree before entry `slot`.
    pub(super) fn slot(&self, slot: usize) -> Option<&Child> {
        match slot.checked_sub(1) {
            None => self.left.as_ref(),
            Some(before) => self.entries[before].right.as_ref(),
        }
    }

    pub(super) fn set_slot(&mut self, slot: usize, child: Option<Child>) {
        match slot.checked_sub(1) {
            None => self.left = child,
            Some(before) => self.entries[before].right = child,
        }
        self.cid = None;
    }

    /// The bounds of the subtree before entry `slot`.
    pub(super) fn bounds<'a>(&'a self, slot: usize, outer: Bounds<'a>) -> Bounds<'a> {
        let before = slot.checked_sub(1).map(|before| &*self.entries[before].key);
        let after = self.entries.get(slot).map(|entry| &*entry.key);
        Bounds {
            low: before.or(outer.low),
            high: after.or(outer.high),
        }
    }

    /// Read and check one node. The layer of the top node follows from its keys.
    pub(super) fn load(
        blocks: &dyn Blocks,
        cid: &Cid,
        layer: Option<u8>,
        bounds: Bounds<'_>,
    ) -> Result<Self, TreeError> {
        let bytes = blocks.block(cid).ok_or(TreeError::Missing(*cid))?;
        if Cid::of(Codec::Drisl, &bytes) != *cid {
            return Err(TreeError::Corrupt(*cid));
        }
        let node = Object::from_drisl(&bytes, Limits::DEFAULT).ok();
        let node = node.and_then(|node| Self::read(&node, layer));
        let mut node = node.ok_or(TreeError::Invalid(*cid))?;
        let first = node.entries.first().map(|entry| &*entry.key);
        let last = node.entries.last().map(|entry| &*entry.key);
        // An empty node says nothing of its keys. Its subtree has the same
        // bounds and is checked in turn.
        if first.is_some_and(|key| bounds.low.is_some_and(|low| key <= low))
            || last.is_some_and(|key| bounds.high.is_some_and(|high| key >= high))
        {
            return Err(TreeError::Invalid(*cid));
        }
        node.cid = Some(*cid);
        Ok(node)
    }

    fn read(object: &Object, layer: Option<u8>) -> Option<Self> {
        let left = child(object.get("l")?)?;
        let Data::Array(items) = object.get("e")? else {
            return None;
        };
        if object.entries().len() != 2 || items.len() > MAX_ENTRIES {
            return None;
        }
        let mut entries: Vec<Entry> = Vec::with_capacity(items.len());
        for item in items {
            let Data::Object(item) = item else {
                return None;
            };
            let (Data::Integer(shared), Data::Bytes(rest), Data::Link(value)) =
                (item.get("p")?, item.get("k")?, item.get("v")?)
            else {
                return None;
            };
            let before = entries.last().map_or(&[][..], |entry| &*entry.key);
            let shared = usize::try_from(*shared).ok()?;
            let key = [before.get(..shared)?, rest].concat();
            // The shared part must be as long as it can be, and keys ascend.
            let known = entries.is_empty() || *key > *before;
            if item.entries().len() != 4
                || key.is_empty()
                || key.len() > MAX_KEY_BYTES
                || !known
                || common_prefix(before, &key) != shared
            {
                return None;
            }
            entries.push(Entry {
                key: key.into(),
                value: *value,
                right: child(item.get("t")?)?,
            });
        }
        let layer = match (layer, entries.first()) {
            (Some(layer), _) => layer,
            (None, Some(first)) => depth(&first.key),
            // The top node is empty only if the whole tree is.
            (None, None) if left.is_none() => return Some(Self::new(0, None, entries)),
            (None, None) => return None,
        };
        let subtrees = left.is_some() || entries.iter().any(|entry| entry.right.is_some());
        let valid = entries.iter().all(|entry| depth(&entry.key) == layer)
            && (layer > 0 || !subtrees)
            && (left.is_some() || !entries.is_empty());
        valid.then(|| Self::new(layer, left, entries))
    }

    /// Give this node and every new one below it an identifier, and add their
    /// bytes to `out`.
    pub(super) fn save(
        node: &Arc<Self>,
        out: &mut BlockMap,
    ) -> Result<(Arc<Self>, Cid), DataError> {
        if let Some(cid) = node.cid {
            return Ok((Arc::clone(node), cid));
        }
        let mut link = |child: &Option<Child>| {
            Ok(match child {
                None => (None, Data::Null),
                Some(Child::Stored(cid)) => (child.clone(), Data::Link(*cid)),
                Some(Child::Loaded(node)) => {
                    let (node, cid) = Self::save(node, out)?;
                    (Some(Child::Loaded(node)), Data::Link(cid))
                }
            })
        };
        let (left, left_link) = link(&node.left)?;
        let mut before: &[u8] = &[];
        let mut entries = Vec::with_capacity(node.entries.len());
        let mut items = Vec::with_capacity(node.entries.len());
        for entry in &node.entries {
            let (right, right_link) = link(&entry.right)?;
            let shared = common_prefix(before, &entry.key);
            before = &entry.key;
            let length = i64::try_from(shared).or(Err(DataError::IntegerRange))?;
            items.push(Data::Object(object([
                ("p", Data::Integer(length)),
                ("k", Data::Bytes(entry.key[shared..].to_vec())),
                ("v", Data::Link(entry.value)),
                ("t", right_link),
            ])?));
            entries.push(Entry {
                right,
                ..entry.clone()
            });
        }
        let bytes = object([("l", left_link), ("e", Data::Array(items))])?.to_drisl();
        let cid = out.insert(Codec::Drisl, bytes);
        let mut saved = Self::new(node.layer, left, entries);
        saved.cid = Some(cid);
        Ok((Arc::new(saved), cid))
    }
}

fn object<const N: usize>(fields: [(&str, Data); N]) -> Result<Object, DataError> {
    Object::new(fields.map(|(name, value)| (name.to_owned(), value)).into())
}

/// A nullable link to a node. The outer `None` is a wrong value.
#[expect(
    clippy::option_option,
    reason = "a wrong link differs from an absent subtree"
)]
fn child(link: &Data) -> Option<Option<Child>> {
    match link {
        Data::Null => Some(None),
        Data::Link(cid) if cid.codec() == Codec::Drisl => Some(Some(Child::Stored(*cid))),
        _ => None,
    }
}

fn common_prefix(left: &[u8], right: &[u8]) -> usize {
    left.iter().zip(right).take_while(|(a, b)| a == b).count()
}
