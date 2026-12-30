// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Whole repositories and slices of them, from and to CAR files.

use core::fmt;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{Read, Write};

use purrack_atproto::{Cid, Codec, Limits as DataLimits, Nsid, Object, RecordKey, Tid};

use crate::blocks::{BlockMap, Blocks};
use crate::car::{CarError, Limits, Reader, Writer};
use crate::commit::{Commit, CommitError};
use crate::tree::{Change, Tree, TreeError};

/// Why a CAR file is no repository.
#[derive(Debug)]
#[non_exhaustive]
pub enum RepositoryError {
    /// The file cannot be read or written.
    Car(CarError),
    /// The commit is not valid.
    Commit(CommitError),
    /// The tree is not valid, or a node is missing.
    Tree(TreeError),
    /// The header names no root.
    NoRoot,
    /// This commit or record is missing.
    Missing(Cid),
    /// This record is not one object of the data model.
    Record(Cid),
    /// A key of the tree is not a collection, a slash and a record key.
    Path(Vec<u8>),
    /// A commit has this revision, which is not later than the one already applied.
    Stale(Tid),
}

impl fmt::Display for RepositoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Car(_) => f.write_str("the CAR file is not valid"),
            Self::Commit(_) => f.write_str("the commit is not valid"),
            Self::Tree(_) => f.write_str("the tree is not valid"),
            Self::NoRoot => f.write_str("the CAR file names no commit"),
            Self::Missing(cid) => write!(f, "the block {cid} is missing"),
            Self::Record(cid) => write!(f, "the record {cid} is not valid data"),
            Self::Path(path) => write!(f, "the path \"{}\" is not valid", path.escape_ascii()),
            Self::Stale(rev) => write!(f, "the revision {rev} is not later than the applied one"),
        }
    }
}

impl core::error::Error for RepositoryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Car(error) => Some(error),
            Self::Commit(error) => Some(error),
            Self::Tree(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CarError> for RepositoryError {
    fn from(error: CarError) -> Self {
        Self::Car(error)
    }
}

impl From<CommitError> for RepositoryError {
    fn from(error: CommitError) -> Self {
        Self::Commit(error)
    }
}

impl From<TreeError> for RepositoryError {
    fn from(error: TreeError) -> Self {
        Self::Tree(error)
    }
}

/// Split a key of the tree into its collection and its record key.
///
/// The collection must be in its normalized spelling.
#[must_use]
pub fn read_path(path: &[u8]) -> Option<(Nsid, RecordKey)> {
    let (collection, key) = core::str::from_utf8(path).ok()?.split_once('/')?;
    let collection = Nsid::new(collection).ok()?;
    (collection.normalized() == collection).then_some(())?;
    Some((collection, RecordKey::new(key).ok()?))
}

/// A complete repository that was read from a CAR file.
///
/// The structure and every record are checked, and the signature is not: call
/// [`Commit::verify`] with the identity of the account.
#[derive(Clone, Debug)]
pub struct Repository {
    /// The commit that the file names first.
    pub commit: Commit,
    /// The tree of the commit.
    pub tree: Tree,
    /// The commit, the nodes and the records, and no other block of the file.
    /// A block that the commit does not reach may belong to a deleted record or
    /// to another account.
    pub blocks: BlockMap,
}

impl Repository {
    /// Read a whole repository.
    ///
    /// The blocks of the file stay in memory next to a copy of those that the commit
    /// reaches, so this can need twice `limits.max_bytes`. Their order does not matter.
    ///
    /// # Errors
    /// [`RepositoryError`] if a block is corrupt, if the commit, a node or a
    /// record is missing or not valid, or if a key is no path.
    pub fn read(source: impl Read, limits: Limits) -> Result<Self, RepositoryError> {
        let (commit, all) = read_blocks(source, limits)?;
        let tree = Tree::open(&commit.content().data, &all)?;
        let mut blocks = BlockMap::default();
        blocks.insert(Codec::Drisl, commit.bytes().to_vec());
        for entry in tree.entries(&[], &all) {
            let (path, _) = entry?;
            if read_path(&path).is_none() {
                return Err(RepositoryError::Path(path.to_vec()));
            }
        }
        for cid in tree.contents(&all) {
            let cid = cid?;
            // One record can stand under many keys.
            if blocks.block(&cid).is_none() {
                blocks.insert(Codec::Drisl, read_record(&cid, &all)?.0.into_owned());
            }
        }
        Ok(Self {
            commit,
            tree,
            blocks,
        })
    }
}

/// Write a whole repository: the commit, then each node before its parts.
///
/// The work goes from `blocks` to `sink` one block at a time, and each block goes
/// once. Only the identifiers written so far stay in memory.
///
/// # Errors
/// [`RepositoryError`] if a block is missing or the sink fails.
pub fn write_repository<W: Write>(
    commit: &Commit,
    blocks: &dyn Blocks,
    sink: W,
) -> Result<W, RepositoryError> {
    let tree = Tree::open(&commit.content().data, blocks)?;
    let mut output = Output::new(commit, blocks, sink)?;
    for cid in tree.contents(blocks) {
        output.put(cid?)?;
    }
    Ok(output.car.into_inner())
}

/// Write the slice of `commit` for `changes`, the changes since an earlier tree.
///
/// It holds the commit, the created and updated records, every node that is new
/// since then, and the nodes that the inversion of the changes needs.
///
/// # Errors
/// [`RepositoryError`] if a block is missing or the sink fails.
pub fn write_slice<W: Write>(
    commit: &Commit,
    changes: &[Change],
    blocks: &dyn Blocks,
    sink: W,
) -> Result<W, RepositoryError> {
    let top = commit.content().data;
    let tree = Tree::open(&top, blocks)?;
    let mut output = Output::new(commit, blocks, sink)?;
    output.put(top)?;
    for change in changes {
        for cid in tree
            .proof(&change.key, blocks)?
            .into_iter()
            .chain(change.after)
        {
            output.put(cid)?;
        }
    }
    Ok(output.car.into_inner())
}

/// Write the proof of what `key` holds in `commit`: a record or nothing.
///
/// # Errors
/// [`RepositoryError`] if a block is missing or the sink fails.
pub fn write_proof<W: Write>(
    commit: &Commit,
    key: &[u8],
    blocks: &dyn Blocks,
    sink: W,
) -> Result<W, RepositoryError> {
    let tree = Tree::open(&commit.content().data, blocks)?;
    let record = tree.get(key, blocks)?;
    let mut output = Output::new(commit, blocks, sink)?;
    for cid in tree.proof(key, blocks)?.into_iter().chain(record) {
        output.put(cid)?;
    }
    Ok(output.car.into_inner())
}

/// A CAR file that begins with a commit and holds each block once.
struct Output<'a, W> {
    car: Writer<W>,
    blocks: &'a dyn Blocks,
    written: BTreeSet<Cid>,
}

impl<'a, W: Write> Output<'a, W> {
    fn new(commit: &Commit, blocks: &'a dyn Blocks, sink: W) -> Result<Self, RepositoryError> {
        let mut car = Writer::new(sink, &[*commit.cid()])?;
        car.write(commit.cid(), commit.bytes())?;
        Ok(Self {
            car,
            blocks,
            written: BTreeSet::from([*commit.cid()]),
        })
    }

    fn put(&mut self, cid: Cid) -> Result<(), RepositoryError> {
        if self.written.insert(cid) {
            let bytes = self.blocks.block(&cid);
            let bytes = bytes.ok_or(RepositoryError::Missing(cid))?;
            self.car.write(&cid, &bytes)?;
        }
        Ok(())
    }
}

/// What one commit says about one key, read from its proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The commit.
    pub commit: Commit,
    /// The record with its bytes, or `None` if the commit has no such key.
    pub record: Option<(Cid, Vec<u8>)>,
}

impl Proof {
    /// Read the proof of what `key` holds.
    ///
    /// The signature is not checked: call [`Commit::verify`].
    ///
    /// # Errors
    /// [`RepositoryError`] if the file does not show what the key holds, or for
    /// an error as in [`Repository::read`].
    pub fn read(source: impl Read, limits: Limits, key: &[u8]) -> Result<Self, RepositoryError> {
        let (commit, blocks) = read_blocks(source, limits)?;
        let tree = Tree::open(&commit.content().data, &blocks)?;
        let record = match tree.get(key, &blocks)? {
            Some(cid) => Some((cid, read_record(&cid, &blocks)?.0.into_owned())),
            None => None,
        };
        Ok(Self { commit, record })
    }
}

/// The slice of a commit, whose changes were verified.
#[derive(Clone, Debug)]
pub struct Slice {
    /// The new commit.
    pub commit: Commit,
    /// The commit, the new nodes and records, and the nodes that the check read.
    /// Other blocks of the file are left out.
    pub blocks: BlockMap,
}

impl Slice {
    /// Read a slice and check that `changes` are exactly those between the tree
    /// `before` and the tree of its commit, each at a key of its own. A stated change
    /// that leaves its key as it was may be there. Without changes, the file can lack
    /// the top node.
    ///
    /// The signature is not checked: call [`Commit::verify`]. Compare the
    /// revision with that of the commit before as well.
    ///
    /// # Errors
    /// [`TreeError::Conflict`] within [`RepositoryError`] if the changes are
    /// wrong or not complete, and other errors as for [`Repository::read`].
    pub fn read(
        source: impl Read,
        limits: Limits,
        before: &Cid,
        changes: &[Change],
    ) -> Result<Self, RepositoryError> {
        let (commit, all) = read_blocks(source, limits)?;
        let mut blocks = BlockMap::default();
        blocks.insert(Codec::Drisl, commit.bytes().to_vec());
        for change in changes {
            if read_path(&change.key).is_none() {
                return Err(RepositoryError::Path(change.key.to_vec()));
            }
            if let Some(record) = change.after {
                blocks.insert(Codec::Drisl, read_record(&record, &all)?.0.into_owned());
            }
        }
        let top = commit.content().data;
        if changes.is_empty() && top == *before {
            if let Some(bytes) = all.block(&top) {
                blocks.insert(top.codec(), bytes.into_owned());
            }
            return Ok(Self { commit, blocks });
        }
        // The inversion reads each node that differs from the tree before.
        let source = Recorder {
            blocks: &all,
            read: RefCell::default(),
        };
        let mut inverted = Tree::open(&top, &source)?;
        inverted.apply(changes.iter().cloned().map(Change::inverse), &source)?;
        if inverted.save(&mut BlockMap::default())? != *before {
            return Err(TreeError::Conflict.into());
        }
        for cid in source.read.into_inner() {
            if let Some(bytes) = all.block(&cid) {
                blocks.insert(cid.codec(), bytes.into_owned());
            }
        }
        Ok(Self { commit, blocks })
    }
}

/// A source that remembers what was read from it.
struct Recorder<'a> {
    blocks: &'a BlockMap,
    read: RefCell<BTreeSet<Cid>>,
}

impl Blocks for Recorder<'_> {
    fn block(&self, cid: &Cid) -> Option<Cow<'_, [u8]>> {
        let bytes = self.blocks.block(cid)?;
        self.read.borrow_mut().insert(*cid);
        Some(bytes)
    }
}

/// The bytes of a record and the one object of the data model that they are.
pub(crate) fn read_record<'a>(
    cid: &Cid,
    blocks: &'a BlockMap,
) -> Result<(Cow<'a, [u8]>, Object), RepositoryError> {
    let bytes = blocks.block(cid).ok_or(RepositoryError::Missing(*cid))?;
    let object = (cid.codec() == Codec::Drisl)
        .then(|| Object::from_drisl(&bytes, DataLimits::DEFAULT).ok())
        .flatten()
        .ok_or(RepositoryError::Record(*cid))?;
    Ok((bytes, object))
}

/// Read every block and the commit that the header names first.
fn read_blocks(source: impl Read, limits: Limits) -> Result<(Commit, BlockMap), RepositoryError> {
    let mut car = Reader::new(source, limits)?;
    let root = *car.roots().first().ok_or(RepositoryError::NoRoot)?;
    let mut blocks = BlockMap::default();
    for block in car.by_ref() {
        let (cid, bytes) = block?;
        blocks.insert(cid.codec(), bytes);
    }
    let bytes = blocks.block(&root).ok_or(RepositoryError::Missing(root))?;
    let commit = Commit::from_bytes(&bytes)?;
    if *commit.cid() != root {
        // The root names the bytes of the commit under another codec.
        return Err(RepositoryError::NoRoot);
    }
    Ok((commit, blocks))
}
