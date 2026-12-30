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
use crate::commit::{Commit, CommitError};
use crate::tree::{Parts, Tree, TreeError};

/// A source of blobs by their pins.
///
/// It need not check a blob: the reader compares the bytes with the pin.
pub trait Pinned {
    /// The bytes of `pin`, or `None` if this source lacks them.
    fn blob(&self, pin: &ValueName) -> Option<Cow<'_, [u8]>>;
}

/// The media type of a commit that [`Store::checkpoint`] wrote as the head of an
/// account. A record can have the form of a commit, and it never has this label.
const HEAD: &str = "application/x.purrack.commit";

/// The blobs of a GTS file of generation 2 that was read.
#[derive(Clone, Default)]
pub struct Blobs<'a> {
    bytes: BTreeMap<[u8; 32], &'a [u8]>,
    heads: BTreeSet<[u8; 32]>,
}

impl fmt::Debug for Blobs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Blobs").field(&self.bytes.len()).finish()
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
        let mut found = Self::default();
        for blob in visible {
            found.bytes.insert(blob.name.digest, &*blob.bytes);
            // The same bytes can also be a record without the label.
            if blob.media_type.as_deref() == Some(HEAD) {
                found.heads.insert(blob.name.digest);
            }
        }
        Ok(found)
    }
}

impl Pinned for Blobs<'_> {
    fn blob(&self, pin: &ValueName) -> Option<Cow<'_, [u8]>> {
        let bytes = self.bytes.get(&pin.digest)?;
        Some(Cow::Borrowed(*bytes))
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
    /// The bytes of a head do not read back as a commit.
    Commit(CommitError),
    /// The account did not sign its newest commit.
    Refused,
    /// The account has two valid commits of its newest revision.
    Fork,
    /// The tree of the commit is not valid, or the file lacks a block of it.
    Tree(TreeError),
    /// The commit belongs to another account.
    OtherAccount,
    /// The revision does not follow that of the last commit.
    Revision,
    /// The commit reaches this block, which is neither new nor one of the account in
    /// the file.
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
            Self::Commit(_) => f.write_str("the bytes of a head are no valid commit"),
            Self::Refused => f.write_str("the account did not sign its newest commit"),
            Self::Fork => f.write_str("the account has two commits of one revision"),
            Self::Tree(_) => f.write_str("the tree of the commit is not valid"),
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
            Self::Commit(error) => Some(error),
            Self::Tree(error) => Some(error),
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
    /// The nodes among them. All that such a node reaches has a pin. A record can have
    /// the form of a node, and what it names was never looked for.
    nodes: BTreeSet<Cid>,
}

impl Index {
    /// The index of an account without a commit.
    #[must_use]
    pub const fn new(did: Did) -> Self {
        Self {
            did,
            head: None,
            pins: BTreeMap::new(),
            nodes: BTreeSet::new(),
        }
    }

    /// Build the index of every account from the blobs of a file alone.
    ///
    /// The newest commit that [`Store::checkpoint`] wrote for an account counts. A
    /// record with the form of a commit does not. `holds` decides whether the account
    /// signed that commit: call [`Commit::verify`] there with the identity that the
    /// account had at that time. Blocks that the commit does not reach, such as deleted
    /// records, get no pin.
    ///
    /// Each account has a result of its own, so the fault of one leaves the others
    /// readable. An older commit never takes the place of one that fails.
    ///
    /// # Errors
    /// [`StoreError::Commit`] if a blob with the label of a head is no commit. For one
    /// account, [`StoreError`] if `holds` refuses its newest commit, if it has two of
    /// that revision, or if a block of the tree is missing or not valid.
    pub fn rebuild(
        blobs: &Blobs<'_>,
        holds: &dyn Fn(&Commit) -> bool,
    ) -> Result<BTreeMap<Did, Result<Self, StoreError>>, StoreError> {
        let mut newest: BTreeMap<Did, Vec<Commit>> = BTreeMap::new();
        for bytes in blobs.heads.iter().filter_map(|head| blobs.bytes.get(head)) {
            let commit = Commit::from_bytes(bytes).map_err(StoreError::Commit)?;
            let revision = commit.content().rev;
            match newest.entry(commit.content().did.clone()) {
                Entry::Vacant(commits) => {
                    commits.insert(vec![commit]);
                }
                Entry::Occupied(mut commits) => {
                    let commits = commits.get_mut();
                    let last = commits.first().map(|last| last.content().rev);
                    if last < Some(revision) {
                        commits.clear();
                    }
                    if last <= Some(revision) {
                        commits.push(commit);
                    }
                }
            }
        }
        let bytes = blobs.bytes.values();
        let all = Checked(
            bytes
                .map(|bytes| (Cid::of(Codec::Drisl, bytes), *bytes))
                .collect(),
        );
        let indexes = newest.into_iter().map(|(did, commits)| {
            let index = Self::open(&did, commits, &all, holds);
            (did, index)
        });
        Ok(indexes.collect())
    }

    /// The index of `did`, whose newest commits are `commits`.
    fn open(
        did: &Did,
        commits: Vec<Commit>,
        all: &Checked<'_>,
        holds: &dyn Fn(&Commit) -> bool,
    ) -> Result<Self, StoreError> {
        let mut commits = commits.into_iter().filter(holds);
        let head = commits.next().ok_or(StoreError::Refused)?;
        if commits.next().is_some() {
            return Err(StoreError::Fork);
        }
        let (pins, nodes) = all.pins(&head).map_err(StoreError::Tree)?;
        Ok(Self {
            did: did.clone(),
            head: Some(head),
            pins,
            nodes,
        })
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

type Pins = (BTreeMap<Cid, ValueName>, BTreeSet<Cid>);

impl Checked<'_> {
    /// The pins of all that `head` reaches, and the nodes among them.
    fn pins(&self, head: &Commit) -> Result<Pins, TreeError> {
        let tree = Tree::open(&head.content().data, self)?;
        let parts = tree.parts(self, &|_| false)?;
        let mut pins = BTreeMap::from([(*head.cid(), ValueName::of(head.bytes()))]);
        for cid in parts.nodes.iter().chain(&parts.records) {
            let bytes = self.0.get(cid).ok_or(TreeError::Missing(*cid))?;
            pins.insert(*cid, ValueName::of(bytes));
        }
        Ok((pins, parts.nodes))
    }
}

/// The blocks of one account: those in the file by their pins, and the new ones in
/// memory up to a limit.
///
/// A block of another account is absent here, even if the file holds it, and
/// [`checkpoint`](Self::checkpoint) refuses a commit that reaches one. The pins of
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
    /// The head that the store had when the checkpoint was made.
    after: Option<Cid>,
    pins: Vec<(Cid, ValueName)>,
    nodes: BTreeSet<Cid>,
    /// Every new block of that time, whether the head reaches it or not.
    seen: BTreeSet<Cid>,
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

    /// Append the new blocks that `head` reaches, and then `head`, to a segment.
    ///
    /// The order of the blocks depends on their identifiers alone, so the same
    /// blocks give the same bytes. The caller ends the segment with a GTS commit,
    /// publishes the file and then calls [`published`](Self::published). Until then
    /// the store stays as it was, so a failed publication loses nothing.
    ///
    /// The signature is not checked. Call [`Commit::verify`] first, because
    /// [`Index::rebuild`] gives no index for an account that did not sign its newest
    /// commit.
    ///
    /// # Errors
    /// [`StoreError`] if the bytes of `head` do not read back as a commit, if it belongs
    /// to another account or does not follow the last commit, if its tree is not valid,
    /// if this store lacks a node or a record that `head` reaches, or if the writer
    /// fails. A record whose identifier has another codec than DRISL counts
    /// as lacking. Only a failure of the writer comes after the first block.
    pub fn checkpoint<W: Write>(
        &self,
        head: &Commit,
        writer: &mut SegmentWriter<W>,
    ) -> Result<Checkpoint, StoreError> {
        self.follows(head)?;
        let parts = self.reached(head).map_err(|error| match error {
            TreeError::Missing(cid) => StoreError::Missing(cid),
            error => StoreError::Tree(error),
        })?;
        let mut pins = Vec::new();
        let blocks = self.new.iter();
        let blocks =
            blocks.filter(|(cid, _)| parts.nodes.contains(cid) || parts.records.contains(cid));
        let blocks = blocks.map(|(cid, bytes)| (cid, bytes, None));
        for (cid, bytes, label) in blocks.chain([(head.cid(), head.bytes(), Some(HEAD))]) {
            writer.add_blob(bytes, label).map_err(StoreError::Write)?;
            pins.push((*cid, ValueName::of(bytes)));
        }
        Ok(Checkpoint {
            head: head.clone(),
            after: self.index.head().map(|last| *last.cid()),
            pins,
            nodes: parts.nodes,
            seen: self.new.iter().map(|(cid, _)| *cid).collect(),
        })
    }

    /// Check that `head` is a later commit of this account.
    fn follows(&self, head: &Commit) -> Result<(), StoreError> {
        // A head that `Index::rebuild` cannot read would make the whole file unreadable.
        Commit::from_bytes(head.bytes()).map_err(StoreError::Commit)?;
        let content = head.content();
        if content.did != self.index.did {
            return Err(StoreError::OtherAccount);
        }
        let last = self.index.head().map(|last| last.content().rev);
        if last.is_some_and(|last| last >= content.rev) {
            return Err(StoreError::Revision);
        }
        Ok(())
    }

    /// What `head` reaches, without the subtrees that an earlier commit reached.
    fn reached(&self, head: &Commit) -> Result<Parts, TreeError> {
        let tree = Tree::open(&head.content().data, self)?;
        let parts = tree.parts(self, &|cid| self.index.nodes.contains(cid))?;
        let is_held = |cid: &Cid| {
            cid.codec() == Codec::Drisl
                && (self.new.block(cid).is_some() || self.index.pin(cid).is_some())
        };
        match parts.records.iter().find(|cid| !is_held(cid)) {
            Some(cid) => Err(TreeError::Missing(*cid)),
            None => Ok(parts),
        }
    }

    /// Take the blocks of a durable `checkpoint` from `source`, which holds them now.
    ///
    /// Every block that was new at the checkpoint leaves memory, also one that its
    /// commit does not reach, such as a node of an intermediate tree. Blocks that were
    /// added later stay.
    ///
    /// Give a checkpoint only to the store that made it. Another store with the same
    /// head is not told apart, and it can lack the pins of blocks that this one kept.
    ///
    /// # Errors
    /// [`StoreError`] if the checkpoint belongs to another account, does not follow the
    /// last commit, or was made when the store had another head. The store then stays
    /// as it was.
    pub fn published(&mut self, checkpoint: Checkpoint, source: S) -> Result<(), StoreError> {
        self.follows(&checkpoint.head)?;
        // The checkpoint left out the blocks that were known below that head.
        if checkpoint.after != self.index.head().map(|last| *last.cid()) {
            return Err(StoreError::Revision);
        }
        self.source = source;
        self.index.pins.extend(checkpoint.pins);
        self.index.nodes.extend(checkpoint.nodes);
        self.index.head = Some(checkpoint.head);
        self.new.retain(|cid| !checkpoint.seen.contains(cid));
        self.new_bytes = self.new.iter().map(|(_, bytes)| bytes.len()).sum();
        Ok(())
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
