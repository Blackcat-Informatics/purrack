// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The structural view of the records of a repository.

use std::collections::BTreeMap;
use std::sync::Arc;

use purrack_atproto::{AtIdentifier, AtUri, Cid, Data, Object, Tid};

use crate::repository::{Repository, RepositoryError, read_path, read_record};

/// A record of a repository, with the identities that keep it apart from its commit.
///
/// The value is the record as stored. Its fields keep their order, its unknown fields
/// stay, and a duplicate array item stays. Nothing in it is interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordView {
    /// The record identity: the account and the path, as an AT URI.
    pub uri: AtUri,
    /// The collection and the record key, which is the path of the record in the tree.
    pub path: String,
    /// The content version: the identifier of the record's bytes.
    pub record: Cid,
    /// The revision of the signed commit that reaches the record.
    pub revision: Tid,
    /// The signed commit.
    pub commit: Cid,
    /// The root of the tree of that commit.
    pub tree_root: Cid,
    /// The value as stored. Records with the same content share one copy.
    pub value: Arc<Object>,
    /// Every CID link in the value, in document order.
    pub links: Arc<[Cid]>,
}

impl Repository {
    /// The records of this repository, in the order of their paths.
    ///
    /// Each record gives its identity, its content version and the commit and tree root
    /// that reach it. Observations of a host are not part of the repository and are not
    /// given here.
    ///
    /// The signature of the commit is not checked: call [`Commit::verify`](crate::Commit::verify)
    /// with the identity of the account. The records are those of
    /// [`tree`](Repository::tree). The commit and root that each view names are those of
    /// [`commit`](Repository::commit), so they describe a repository as it was read, not
    /// one whose tree was edited.
    ///
    /// # Errors
    /// [`RepositoryError`] if a record is missing or is not one object of the data
    /// model, or if a key of the tree is not a collection and a record key.
    pub fn records(&self) -> Result<Vec<RecordView>, RepositoryError> {
        let content = self.commit.content();
        let commit = *self.commit.cid();
        let mut views = Vec::new();
        // One record can stand under many keys.
        let mut contents: BTreeMap<Cid, (Arc<Object>, Arc<[Cid]>)> = BTreeMap::new();
        for entry in self.tree.entries(&[], &self.blocks) {
            let (path, record) = entry?;
            let (collection, key) =
                read_path(&path).ok_or_else(|| RepositoryError::Path(path.to_vec()))?;
            let text = format!("{collection}/{key}");
            let (value, links) = if let Some(content) = contents.get(&record) {
                content.clone()
            } else {
                let (_, value) = read_record(&record, &self.blocks)?;
                let mut links = Vec::new();
                collect_links(&value, &mut links);
                let content = (Arc::new(value), links.into());
                contents.insert(record, content.clone());
                content
            };
            views.push(RecordView {
                uri: AtUri::record(AtIdentifier::Did(content.did.clone()), collection, key),
                path: text,
                record,
                revision: content.rev,
                commit,
                tree_root: content.data,
                value,
                links,
            });
        }
        Ok(views)
    }
}

/// Push the CID links of `object` onto `links`, in document order.
fn collect_links(object: &Object, links: &mut Vec<Cid>) {
    for (_, value) in object.entries() {
        collect_value(value, links);
    }
}

fn collect_value(value: &Data, links: &mut Vec<Cid>) {
    match value {
        Data::Link(cid) => links.push(*cid),
        Data::Array(items) => {
            for item in items {
                collect_value(item, links);
            }
        }
        Data::Object(object) => collect_links(object, links),
        Data::Null | Data::Bool(_) | Data::Integer(_) | Data::String(_) | Data::Bytes(_) => {}
    }
}
