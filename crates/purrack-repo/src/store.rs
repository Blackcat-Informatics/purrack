// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The blocks of repositories in a GTS file.
//!
//! A block keeps its exact bytes as one blob. It then has two names that share
//! nothing: its [`Cid`], which the protocol uses, and its pin, which is the digest
//! and the length that GTS uses. An index maps the one to the other for one account,
//! and each name is checked against the bytes on its own.
//!
//! The caller owns the GTS writer and the GTS read. It signs the file, decides
//! whom it trusts and sets the limits there. The signature of a commit is another
//! matter, which [`Index::rebuild`] asks for.

use core::fmt;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::io::Write;

use purrack_atproto::{Cid, Codec, Did};
use purrdf_gts::v2::{RdfGraph, SegmentWriteError, SegmentWriter, ValueName, Visibility};

use crate::blocks::{BlockMap, Blocks};
use crate::commit::Commit;
use crate::tree::{Tree, TreeError};

/// A source of blobs by their pins.
///
/// It need not check a blob: the reader compares the bytes with the pin.
pub trait Pinned {
    /// The bytes of `pin`, or `None` if this source lacks them.
    fn blob(&self, pin: &ValueName) -> Option<Cow<'_, [u8]>>;
}

/// The blobs of a GTS file of generation 2 that was read.
#[derive(Clone, Default)]
pub struct Blobs<'a>(BTreeMap<[u8; 32], &'a [u8]>);

impl fmt::Debug for Blobs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Blobs").field(&self.0.len()).finish()
    }
}

impl<'a> Blobs<'a> {
    /// The blobs that `file` holds and does not hide.
    ///
    /// # Errors
    /// [`StoreError`] if the read is not complete, or if the file has frames after
    /// its last commit. Read the committed part of such a file alone.
    pub fn of(file: &'a RdfGraph<'_>) -> Result<Self, StoreError> {
        if !matches!(file.visibility, Visibility::Complete { .. }) || file.left_out != 0 {
            return Err(StoreError::Incomplete);
        }
        let mut segments = file.segment_durability.iter();
        if segments.any(|segment| segment.uncommitted_tail.is_some()) {
            return Err(StoreError::Uncommitted);
        }
        let blobs = file.blobs.iter();
        let visible = blobs.filter(|blob| !file.references.visible.hides_blob(&blob.name.digest));
        Ok(Self(
            visible
                .map(|blob| (blob.name.digest, &*blob.bytes))
                .collect(),
        ))
    }
}

impl Pinned for Blobs<'_> {
    fn blob(&self, pin: &ValueName) -> Option<Cow<'_, [u8]>> {
        self.0.get(&pin.digest).map(|bytes| Cow::Borrowed(*bytes))
    }
}

/// Why repositories cannot be read from a GTS file or written to one.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// The read left out a part of the file.
    Incomplete,
    /// The file has frames after its last commit.
    Uncommitted,
    /// This account has two valid commits of one revision.
    Fork(Did),
    /// The newest commit of this account has no complete tree.
    Tree(Did, TreeError),
    /// The commit belongs to another account.
    OtherAccount,
    /// The revision does not follow that of the last commit.
    Revision,
    /// This block is neither new nor in the file.
    Missing(Cid),
    /// The new blocks have more bytes than the limit.
    Full,
    /// The GTS writer failed.
    Write(SegmentWriteError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("the GTS file was not read as a whole"),
            Self::Uncommitted => f.write_str("the GTS file has frames after its last commit"),
            Self::Fork(did) => write!(f, "{did} has two commits of one revision"),
            Self::Tree(did, _) => write!(f, "the tree of {did} is not complete"),
            Self::OtherAccount => f.write_str("the commit belongs to another account"),
            Self::Revision => f.write_str("the revision does not follow the last one"),
            Self::Missing(cid) => write!(f, "the block {cid} is missing"),
            Self::Full => f.write_str("the new blocks are above their limit"),
            Self::Write(_) => f.write_str("the GTS segment cannot be written"),
        }
    }
}

impl core::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Tree(_, error) => Some(error),
            Self::Write(error) => Some(error),
            _ => None,
        }
    }
}

/// The pins of one account: its newest commit, the nodes and the records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Index {
    did: Did,
    head: Option<Commit>,
    pins: BTreeMap<Cid, ValueName>,
}

impl Index {
    /// The index of an account without a commit.
    #[must_use]
    pub const fn new(did: Did) -> Self {
        Self {
            did,
            head: None,
            pins: BTreeMap::new(),
        }
    }

    /// Build the index of every account from the blobs of a file alone.
    ///
    /// A blob is a commit if it has the form of one and `holds` accepts it. Call
    /// [`Commit::verify`] there with the identity that the account had: a record can
    /// have the form of a commit, and only the signature tells them apart. The
    /// newest revision counts for each account. Blocks that it does not reach, such
    /// as deleted records, get no pin.
    ///
    /// # Errors
    /// [`StoreError`] if an account has two commits of its newest revision, or if a
    /// block of its tree is missing.
    pub fn rebuild(
        blobs: &Blobs<'_>,
        holds: &dyn Fn(&Commit) -> bool,
    ) -> Result<BTreeMap<Did, Self>, StoreError> {
        let mut all = BTreeMap::new();
        let mut heads: BTreeMap<Did, Commit> = BTreeMap::new();
        let mut forks: BTreeMap<Did, Commit> = BTreeMap::new();
        for bytes in blobs.0.values() {
            all.insert(Cid::of(Codec::Drisl, bytes), *bytes);
            let Ok(commit) = Commit::from_bytes(bytes) else {
                continue;
            };
            if !holds(&commit) {
                continue;
            }
            let did = commit.content().did.clone();
            let revision = commit.content().rev;
            match heads.get(&did).map(|head| head.content().rev) {
                Some(newest) if newest > revision => {}
                Some(newest) if newest == revision => {
                    forks.insert(did, commit);
                }
                _ => {
                    heads.insert(did, commit);
                }
            }
        }
        let all = Checked(all);
        let mut indexes = BTreeMap::new();
        for (did, head) in heads {
            let fork = forks.get(&did).map(|fork| fork.content().rev);
            if fork == Some(head.content().rev) {
                return Err(StoreError::Fork(did));
            }
            let pins = all
                .pins(&head)
                .map_err(|error| StoreError::Tree(did.clone(), error))?;
            let index = Self {
                did: did.clone(),
                head: Some(head),
                pins,
            };
            indexes.insert(did, index);
        }
        Ok(indexes)
    }

    /// The account.
    #[must_use]
    pub const fn did(&self) -> &Did {
        &self.did
    }

    /// The newest commit in the file.
    #[must_use]
    pub const fn head(&self) -> Option<&Commit> {
        self.head.as_ref()
    }

    /// The pin of a block of this account.
    #[must_use]
    pub fn pin(&self, cid: &Cid) -> Option<&ValueName> {
        self.pins.get(cid)
    }
}

/// Blocks whose identifiers were computed from their bytes.
struct Checked<'a>(BTreeMap<Cid, &'a [u8]>);

impl Blocks for Checked<'_> {
    fn block(&self, cid: &Cid) -> Option<Cow<'_, [u8]>> {
        self.0.get(cid).map(|bytes| Cow::Borrowed(*bytes))
    }
}

impl Checked<'_> {
    fn pins(&self, head: &Commit) -> Result<BTreeMap<Cid, ValueName>, TreeError> {
        let tree = Tree::open(&head.content().data, self)?;
        let mut pins = BTreeMap::from([(*head.cid(), ValueName::of(head.bytes()))]);
        for cid in tree.contents(self) {
            let cid = cid?;
            // One record can stand under many keys.
            if let Entry::Vacant(pin) = pins.entry(cid) {
                let bytes = self.0.get(&cid).ok_or(TreeError::Missing(cid))?;
                pin.insert(ValueName::of(bytes));
            }
        }
        Ok(pins)
    }
}

/// The blocks of one account: those in the file by their pins, and the new ones in
/// memory up to a limit.
///
/// A block of another account is absent here, even if the file holds it. The pins of
/// blocks that a later commit no longer reaches stay until the next
/// [`Index::rebuild`].
#[derive(Debug)]
pub struct Store<S> {
    index: Index,
    source: S,
    new: BlockMap,
    new_bytes: usize,
    max_new_bytes: usize,
}

/// A segment that was written and is not yet known to be durable.
#[derive(Clone, Debug)]
#[must_use = "the new blocks stay in memory until the segment is durable"]
pub struct Checkpoint {
    head: Commit,
    pins: Vec<(Cid, ValueName)>,
}

impl<S: Pinned> Store<S> {
    /// The blocks of `index`, whose blobs `source` gives.
    pub fn new(index: Index, source: S, max_new_bytes: usize) -> Self {
        Self {
            index,
            source,
            new: BlockMap::default(),
            new_bytes: 0,
            max_new_bytes,
        }
    }

    /// The pins of the account.
    pub const fn index(&self) -> &Index {
        &self.index
    }

    /// Add new blocks: records, or the nodes that [`Tree::save`] gave.
    ///
    /// # Errors
    /// [`StoreError::Full`] if the new blocks would exceed their limit. None of
    /// `blocks` is then added.
    pub fn add(&mut self, blocks: &BlockMap) -> Result<(), StoreError> {
        let unknown = || {
            let blocks = blocks.iter();
            blocks.filter(|(cid, _)| self.block(cid).is_none())
        };
        let bytes = unknown().fold(self.new_bytes, |sum, (_, bytes)| {
            sum.saturating_add(bytes.len())
        });
        if bytes > self.max_new_bytes {
            return Err(StoreError::Full);
        }
        let added: Vec<_> = unknown()
            .map(|(cid, bytes)| (cid.codec(), bytes.to_vec()))
            .collect();
        for (codec, bytes) in added {
            self.new.insert(codec, bytes);
        }
        self.new_bytes = bytes;
        Ok(())
    }

    /// Append the new blocks and then `head` to a segment.
    ///
    /// The order of the blocks depends on their identifiers alone, so the same
    /// blocks give the same bytes. The caller ends the segment with a GTS commit,
    /// publishes the file and then calls [`published`](Self::published). Until then
    /// the store stays as it was, so a failed publication loses nothing.
    ///
    /// # Errors
    /// [`StoreError`] if `head` belongs to another account or does not follow the
    /// last commit, if its top node is missing, or if the writer fails.
    pub fn checkpoint<W: Write>(
        &self,
        head: &Commit,
        writer: &mut SegmentWriter<W>,
    ) -> Result<Checkpoint, StoreError> {
        let content = head.content();
        if content.did != self.index.did {
            return Err(StoreError::OtherAccount);
        }
        let last = self.index.head().map(|last| last.content().rev);
        if last.is_some_and(|last| last >= content.rev) {
            return Err(StoreError::Revision);
        }
        if self.block(&content.data).is_none() {
            return Err(StoreError::Missing(content.data));
        }
        let mut pins = Vec::new();
        let blocks = self.new.iter().filter(|(cid, _)| *cid != head.cid());
        let blocks = blocks.chain([(head.cid(), head.bytes())]);
        for (cid, bytes) in blocks {
            writer.add_blob(bytes, None).map_err(StoreError::Write)?;
            pins.push((*cid, ValueName::of(bytes)));
        }
        Ok(Checkpoint {
            head: head.clone(),
            pins,
        })
    }

    /// Take the blocks of a durable `checkpoint` from `source`, which holds them now,
    /// and drop them from memory. Blocks that were added later stay.
    pub fn published(&mut self, checkpoint: Checkpoint, source: S) {
        self.source = source;
        let written: BTreeSet<_> = checkpoint.pins.iter().map(|(cid, _)| *cid).collect();
        self.index.pins.extend(checkpoint.pins);
        self.index.head = Some(checkpoint.head);
        let mut new = BlockMap::default();
        for (cid, bytes) in self.new.iter() {
            if !written.contains(cid) {
                new.insert(cid.codec(), bytes.to_vec());
            }
        }
        self.new_bytes = new.iter().map(|(_, bytes)| bytes.len()).sum();
        self.new = new;
    }
}

impl<S: Pinned> Blocks for Store<S> {
    fn block(&self, cid: &Cid) -> Option<Cow<'_, [u8]>> {
        if let Some(bytes) = self.new.block(cid) {
            return Some(bytes);
        }
        let pin = self.index.pin(cid)?;
        let bytes = self.source.blob(pin)?;
        // Each name is checked, because neither says anything about the other.
        (ValueName::of(&bytes) == *pin && Cid::of(cid.codec(), &bytes) == *cid).then_some(bytes)
    }
}
