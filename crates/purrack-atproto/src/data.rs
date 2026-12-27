// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The value model that DRISL-CBOR and JSON share.

use core::cmp::Ordering;

use crate::cid::{Cid, Codec};
use crate::error::DataError;

/// The bounds on the work of one decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest input in bytes. Decoding reserves memory in proportion to
    /// the input, so this also bounds the memory.
    pub max_bytes: usize,
    /// The most arrays and objects open at once.
    ///
    /// Decoding uses the call stack once for each level. The default needs less
    /// than 512 KiB in a debug build. The largest value needs up to 2 MiB.
    pub max_depth: u8,
}

impl Limits {
    /// One mebibyte and 64 open arrays and objects.
    pub const DEFAULT: Self = Self {
        max_bytes: 1 << 20,
        max_depth: 64,
    };

    pub(crate) const fn admit(self, len: usize) -> Result<(), DataError> {
        if len > self.max_bytes {
            return Err(DataError::TooLong {
                limit: self.max_bytes,
            });
        }
        Ok(())
    }

    /// The depth for a decoder that also counts the containers which spell a
    /// link or a leaf: up to two levels below the last open object.
    pub(crate) fn decoder_depth(self) -> usize {
        usize::from(self.max_depth) + 2
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// One value of the AT Protocol data model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    /// The explicit null, which differs from an absent field.
    Null,
    /// A boolean.
    Bool(bool),
    /// A signed 64-bit integer.
    Integer(i64),
    /// Unicode text.
    String(String),
    /// Bytes, spelled `$bytes` in JSON.
    Bytes(Vec<u8>),
    /// A link, spelled `$link` in JSON.
    Link(Cid),
    /// Values in order, repeats included.
    Array(Vec<Self>),
    /// Named values. A blob reference is an object of type `blob`.
    Object(Object),
}

/// Named values, each name once, in the order that DRISL-CBOR gives them.
///
/// Every object upholds the rules that need no Lexicon: `$type` is a nonempty
/// string, a blob reference is well formed, and no name reads as a link or as
/// bytes in JSON. Unknown fields stay, also in a blob reference.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Object {
    entries: Vec<(String, Data)>,
}

/// The fields of a blob reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobRef<'a> {
    /// The raw content identifier of the blob.
    pub cid: Cid,
    /// The content type, which is not empty.
    pub mime_type: &'a str,
    /// The length in bytes.
    pub size: u64,
}

/// The order of deterministic CBOR for text keys: a key's length stands in
/// front of its bytes.
fn key_order(left: &str, right: &str) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

impl Object {
    /// Build an object from its fields in any order.
    ///
    /// # Errors
    /// [`DataError`] for a repeated or reserved key, a wrong `$type` or a
    /// malformed blob reference.
    pub fn new(mut entries: Vec<(String, Data)>) -> Result<Self, DataError> {
        entries.sort_by(|(left, _), (right, _)| key_order(left, right));
        if let Some(at) = entries.windows(2).position(|pair| pair[0].0 == pair[1].0) {
            return Err(DataError::DuplicateKey(entries.swap_remove(at).0));
        }
        let object = Self { entries };
        for reserved in ["$link", "$bytes"] {
            if object.get(reserved).is_some() {
                return Err(DataError::ReservedKey(reserved));
            }
        }
        match object.get("$type") {
            None => {}
            Some(Data::String(name)) if name == "blob" => {
                object.read_blob()?;
            }
            Some(Data::String(name)) if !name.is_empty() => {}
            Some(_) => return Err(DataError::InvalidType),
        }
        Ok(object)
    }

    /// The value of the field `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Data> {
        let at = self
            .entries
            .binary_search_by(|(key, _)| key_order(key, name))
            .ok()?;
        self.entries.get(at).map(|(_, value)| value)
    }

    /// The text of the field `name`, when it is a string.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Data::String(text)) => Some(text),
            _ => None,
        }
    }

    /// The fields in the order of DRISL-CBOR.
    #[must_use]
    pub fn entries(&self) -> &[(String, Data)] {
        &self.entries
    }

    /// Take the fields, in the order of DRISL-CBOR.
    #[must_use]
    pub fn into_entries(self) -> Vec<(String, Data)> {
        self.entries
    }

    /// The value of `$type`.
    #[must_use]
    pub fn type_name(&self) -> Option<&str> {
        self.text("$type")
    }

    /// The blob reference that this object is, if its type is `blob`.
    #[must_use]
    pub fn blob(&self) -> Option<BlobRef<'_>> {
        (self.type_name() == Some("blob")).then(|| self.read_blob().ok())?
    }

    fn read_blob(&self) -> Result<BlobRef<'_>, DataError> {
        let Some(&Data::Link(cid)) = self
            .get("ref")
            .filter(|value| matches!(value, Data::Link(cid) if cid.codec() == Codec::Raw))
        else {
            return Err(DataError::InvalidBlob("ref"));
        };
        let mime_type = self
            .text("mimeType")
            .filter(|text| !text.is_empty())
            .ok_or(DataError::InvalidBlob("mimeType"))?;
        let size = match self.get("size") {
            Some(&Data::Integer(size)) => u64::try_from(size).ok(),
            _ => None,
        };
        Ok(BlobRef {
            cid,
            mime_type,
            size: size.ok_or(DataError::InvalidBlob("size"))?,
        })
    }

    /// The content identifier of this object's DRISL-CBOR bytes.
    #[must_use]
    pub fn cid(&self) -> Cid {
        Cid::of(Codec::Drisl, &self.to_drisl())
    }
}
