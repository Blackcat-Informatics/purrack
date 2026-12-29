// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The structural view of the records of a repository, the base of every projection.

use purrack_atproto::{Cid, Data, Limits as DataLimits, Object, Tid};

use crate::repository::{Repository, RepositoryError, read_object, read_path};

/// A record of a repository, with the identities that keep it apart from its commit.
///
/// The value is the record as stored. Its fields keep their order, its unknown fields
/// stay, and a duplicate array item stays. Nothing in it is interpreted, so a
/// projection decides what a link or a field means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordView {
    /// The record identity: the account and the path, as an AT URI.
    pub uri: String,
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
    /// The value as stored.
    pub value: Object,
    /// Every CID link in the value, in document order.
    pub links: Vec<Cid>,
}

impl Repository {
    /// The records of this repository, in the order of their paths.
    ///
    /// Each record gives its identity, its content version and the commit and tree root
    /// that reach it. Observations of a host are not part of the repository and are not
    /// given here.
    ///
    /// # Errors
    /// [`RepositoryError`] if a record is missing or is not one object of the data
    /// model, or if a key of the tree is not a collection and a record key.
    pub fn records(&self) -> Result<Vec<RecordView>, RepositoryError> {
        let content = self.commit.content();
        let commit = *self.commit.cid();
        let mut views = Vec::new();
        for entry in self.tree.entries(&[], &self.blocks) {
            let (path, record) = entry?;
            read_path(&path).ok_or_else(|| RepositoryError::Path(path.to_vec()))?;
            let text = String::from_utf8(path.to_vec())
                .map_err(|error| RepositoryError::Path(error.into_bytes()))?;
            let bytes = read_object(&record, &self.blocks)?;
            let value = Object::from_drisl(&bytes, DataLimits::DEFAULT)
                .map_err(|_error| RepositoryError::Record(record))?;
            let mut links = Vec::new();
            collect_links(&value, &mut links);
            views.push(RecordView {
                uri: format!("at://{}/{text}", content.did.as_str()),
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
