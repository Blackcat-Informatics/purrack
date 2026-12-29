// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The bytes behind content identifiers.

use std::borrow::Cow;
use std::collections::BTreeMap;

use purrack_atproto::{Cid, Codec};

/// A source of blocks.
///
/// It need not check a block: every reader compares the bytes with the
/// identifier.
pub trait Blocks {
    /// The bytes of `cid`, or `None` if this source lacks them.
    fn block(&self, cid: &Cid) -> Option<Cow<'_, [u8]>>;
}

/// Blocks in memory, each under the identifier of its bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockMap(BTreeMap<Cid, Vec<u8>>);

impl BlockMap {
    /// Add `bytes` under the codec `codec` and return their identifier.
    pub fn insert(&mut self, codec: Codec, bytes: Vec<u8>) -> Cid {
        let cid = Cid::of(codec, &bytes);
        self.0.insert(cid, bytes);
        cid
    }

    /// The number of blocks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is no block.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Keep only the blocks whose identifiers `keep` accepts.
    pub(crate) fn retain(&mut self, keep: impl Fn(&Cid) -> bool) {
        self.0.retain(|cid, _| keep(cid));
    }

    /// The blocks in the order of their identifiers.
    pub fn iter(&self) -> impl Iterator<Item = (&Cid, &[u8])> {
        self.0.iter().map(|(cid, bytes)| (cid, bytes.as_slice()))
    }
}

impl Blocks for BlockMap {
    fn block(&self, cid: &Cid) -> Option<Cow<'_, [u8]>> {
        self.0.get(cid).map(|bytes| Cow::Borrowed(bytes.as_slice()))
    }
}
