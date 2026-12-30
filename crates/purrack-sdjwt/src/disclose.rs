// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The claims that the disclosures reveal, by RFC 9901, section 7.1, step 3.

use std::collections::{BTreeMap, BTreeSet};

use purrdf_lex::json::{Object, Value};
use purrdf_lex::json_pointer::push_token;

use crate::base64url;
use crate::error::SdJwtError;
use crate::jws::read_json;
use crate::parse::MAX_TEXT_BYTES;

/// The most arrays and objects that are open at once in the claims. A disclosure can hold the
/// digest of another one, so the limit is on the whole and not only on each part.
pub(crate) const MAX_DEPTH: usize = 64;

pub(crate) const DIGESTS: &str = "_sd";
pub(crate) const ELEMENT: &str = "...";
pub(crate) const HASH: &str = "_sd_alg";
pub(crate) const SHA_256: &str = "sha-256";

/// The claims with each disclosure in its place.
pub(crate) struct Processed {
    pub(crate) claims: Object,
    /// The JSON Pointer in `claims` to what each disclosure reveals, in the order of the
    /// disclosures.
    pub(crate) pointers: Vec<String>,
}

/// Put the disclosures into the signed claims, and remove every digest.
pub(crate) fn process<'a>(
    mut claims: Object,
    disclosures: impl Iterator<Item = &'a str>,
) -> Result<Processed, SdJwtError> {
    match claims.remove(HASH) {
        None => {}
        Some(Value::String(ref name)) if name == SHA_256 => {}
        Some(_) => return Err(SdJwtError::Hash),
    }
    let mut open = BTreeMap::new();
    let mut count = 0;
    for text in disclosures {
        if open
            .insert(base64url::digest(text), (count, text))
            .is_some()
        {
            return Err(SdJwtError::UnknownDisclosure);
        }
        count += 1;
    }
    let mut walk = Walk {
        open,
        seen: BTreeSet::new(),
        path: String::new(),
        pointers: vec![String::new(); count],
        room: MAX_TEXT_BYTES,
    };
    let claims = walk.object(claims, 1)?;
    if !walk.open.is_empty() {
        return Err(SdJwtError::UnknownDisclosure);
    }
    Ok(Processed {
        claims,
        pointers: walk.pointers,
    })
}

struct Walk<'a> {
    /// The disclosures whose digest has not been found, by that digest.
    open: BTreeMap<String, (usize, &'a str)>,
    /// Every digest so far, also those without a disclosure.
    seen: BTreeSet<String>,
    /// The JSON Pointer to the value that is being read. There is one for the whole walk, since
    /// a long name can stand above many values.
    path: String,
    pointers: Vec<String>,
    /// How many more bytes `pointers` can take.
    room: usize,
}

impl Walk<'_> {
    /// Read the member `name` of the value at the path. `index` is the place of its
    /// disclosure, if it has one.
    fn member(
        &mut self,
        name: &str,
        mut value: Value,
        depth: usize,
        index: Option<usize>,
    ) -> Result<Value, SdJwtError> {
        let parent = self.path.len();
        push_token(&mut self.path, name);
        if let Some(place) = index.and_then(|index| self.pointers.get_mut(index)) {
            let room = self.room.checked_sub(self.path.len());
            self.room = room.ok_or(SdJwtError::Limit)?;
            place.clone_from(&self.path);
        }
        let value = match &mut value {
            Value::Object(object) => {
                let object = core::mem::take(object);
                Value::Object(self.object(object, depth + 1)?)
            }
            Value::Array(items) => {
                let items = core::mem::take(items);
                Value::Array(self.array(items, depth + 1)?)
            }
            _ => value,
        };
        self.path.truncate(parent);
        Ok(value)
    }

    fn object(&mut self, mut object: Object, depth: usize) -> Result<Object, SdJwtError> {
        if depth > MAX_DEPTH {
            return Err(SdJwtError::Limit);
        }
        let digests = object.remove(DIGESTS);
        let mut claims = Object::with_capacity(object.len());
        for (name, value) in object.into_members() {
            if is_reserved(&name) {
                return Err(SdJwtError::Reserved);
            }
            let value = self.member(&name, value, depth, None)?;
            claims.push(name, value);
        }
        let Some(digests) = digests else {
            return Ok(claims);
        };
        let digests = digests.as_array().ok_or(SdJwtError::Reserved)?;
        // The names are kept apart, since a search in the object for each would take the
        // square of their number.
        let mut names: BTreeSet<String> = claims.keys().cloned().collect();
        for digest in digests {
            let digest = digest.as_str().ok_or(SdJwtError::Reserved)?;
            let Some((index, mut parts)) = self.find(digest)? else {
                continue;
            };
            let [Value::String(_), Value::String(name), value] = parts.as_mut_slice() else {
                return Err(SdJwtError::Disclosure);
            };
            if is_reserved(name) || !names.insert(name.clone()) {
                return Err(SdJwtError::Disclosure);
            }
            let value = self.member(name, value.take(), depth, Some(index))?;
            claims.push(name.clone(), value);
        }
        Ok(claims)
    }

    fn array(&mut self, items: Vec<Value>, depth: usize) -> Result<Vec<Value>, SdJwtError> {
        if depth > MAX_DEPTH {
            return Err(SdJwtError::Limit);
        }
        let mut values = Vec::with_capacity(items.len());
        for item in items {
            let name = values.len().to_string();
            let digest = item.as_object().and_then(|object| object.get(ELEMENT));
            let Some(digest) = digest else {
                values.push(self.member(&name, item, depth, None)?);
                continue;
            };
            let alone = item.as_object().is_some_and(|object| object.len() == 1);
            let digest = digest
                .as_str()
                .filter(|_| alone)
                .ok_or(SdJwtError::Reserved)?;
            let Some((index, mut parts)) = self.find(digest)? else {
                continue;
            };
            let [Value::String(_), value] = parts.as_mut_slice() else {
                return Err(SdJwtError::Disclosure);
            };
            values.push(self.member(&name, value.take(), depth, Some(index))?);
        }
        Ok(values)
    }

    /// The disclosure of `digest` as the members of its array. `None` for a digest without
    /// one: the claim stays hidden, or the digest is a decoy.
    fn find(&mut self, digest: &str) -> Result<Option<(usize, Vec<Value>)>, SdJwtError> {
        if !self.seen.insert(digest.to_owned()) {
            return Err(SdJwtError::RepeatedDigest);
        }
        let Some((index, text)) = self.open.remove(digest) else {
            return Ok(None);
        };
        match read_json(text)? {
            Value::Array(ref mut parts) => Ok(Some((index, core::mem::take(parts)))),
            _ => Err(SdJwtError::Disclosure),
        }
    }
}

pub(crate) fn is_reserved(name: &str) -> bool {
    matches!(name, DIGESTS | ELEMENT | HASH)
}
