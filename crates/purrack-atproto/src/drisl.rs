// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! DRISL-CBOR, the encoding that content identifiers and signatures cover.

use core::mem;

use purrdf_lex::cbor::{self, DecodeErrorKind, Value, head};

use crate::cid::Cid;
use crate::data::{Data, Limits, Object};
use crate::error::DataError;

/// The CBOR tag of a link.
const LINK: u64 = 42;

impl Object {
    /// Decode one object from DRISL-CBOR.
    ///
    /// # Errors
    /// [`DataError`] for bytes that [`Object::to_drisl`] would not write, and
    /// for input beyond `limits`.
    pub fn from_drisl(bytes: &[u8], limits: Limits) -> Result<Self, DataError> {
        limits.admit(bytes.len())?;
        let depth = cbor::Limits {
            max_depth: limits.decoder_depth(),
        };
        let value =
            cbor::decode_deterministic(bytes, depth).map_err(|error| match error.kind() {
                DecodeErrorKind::Depth { .. } => DataError::TooDeep {
                    limit: limits.max_depth,
                },
                _ => DataError::Cbor(error),
            })?;
        match read(value, limits, limits.max_depth)? {
            Data::Object(object) => Ok(object),
            _ => Err(DataError::NotAnObject),
        }
    }

    /// Encode this object as DRISL-CBOR. Equal objects have equal bytes.
    ///
    /// The encoder uses the call stack once for each level of nesting. Decoded
    /// objects are bounded by [`Limits::max_depth`].
    #[must_use]
    pub fn to_drisl(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_object(self, &mut out);
        out
    }
}

/// Convert a CBOR item with `room` for further open arrays and objects.
fn read(mut value: Value, limits: Limits, room: u8) -> Result<Data, DataError> {
    let inner = || {
        room.checked_sub(1).ok_or(DataError::TooDeep {
            limit: limits.max_depth,
        })
    };
    Ok(match &mut value {
        Value::Null => Data::Null,
        Value::Bool(value) => Data::Bool(*value),
        Value::Integer(value) => Data::Integer(
            i64::try_from(value.get())
                .ok()
                .ok_or(DataError::IntegerRange)?,
        ),
        Value::Text(text) => Data::String(mem::take(text)),
        Value::Bytes(bytes) => Data::Bytes(mem::take(bytes)),
        Value::Tag(LINK, inner) => match inner.as_bytes() {
            Some([0, cid @ ..]) => Data::Link(Cid::from_bytes(cid)?),
            _ => return Err(DataError::InvalidLink),
        },
        Value::Tag(tag, _) => return Err(DataError::Tag(*tag)),
        Value::Simple(value) => return Err(DataError::Simple(*value)),
        Value::Float(_) => return Err(DataError::Float),
        Value::Array(items) => {
            let room = inner()?;
            let items = mem::take(items)
                .into_iter()
                .map(|item| read(item, limits, room));
            Data::Array(items.collect::<Result<_, _>>()?)
        }
        Value::Map(entries) => {
            let room = inner()?;
            let entries = mem::take(entries).into_iter().map(|(key, value)| {
                let key = key.into_text().ok().ok_or(DataError::KeyNotAString)?;
                Ok((key, read(value, limits, room)?))
            });
            Data::Object(Object::new(entries.collect::<Result<_, DataError>>()?)?)
        }
    })
}

fn write(value: &Data, out: &mut Vec<u8>) {
    match value {
        Data::Null => head::push_head(out, head::SIMPLE, 22),
        Data::Bool(value) => head::push_head(out, head::SIMPLE, 20 + u64::from(*value)),
        Data::Integer(value) => {
            // CBOR writes a negative integer as its distance below -1.
            let major = if *value < 0 {
                head::NEGATIVE
            } else {
                head::UNSIGNED
            };
            head::push_head(
                out,
                major,
                (if *value < 0 { !value } else { *value }).unsigned_abs(),
            );
        }
        Data::String(text) => write_run(head::TEXT, text.as_bytes(), out),
        Data::Bytes(bytes) => write_run(head::BYTES, bytes, out),
        Data::Link(cid) => {
            let cid = cid.to_bytes();
            head::push_head(out, head::TAG, LINK);
            head::push_head(out, head::BYTES, 1 + cid.len() as u64);
            out.push(0);
            out.extend_from_slice(&cid);
        }
        Data::Array(items) => {
            head::push_head(out, head::ARRAY, items.len() as u64);
            for item in items {
                write(item, out);
            }
        }
        Data::Object(object) => write_object(object, out),
    }
}

fn write_object(object: &Object, out: &mut Vec<u8>) {
    head::push_head(out, head::MAP, object.entries().len() as u64);
    for (key, value) in object.entries() {
        write_run(head::TEXT, key.as_bytes(), out);
        write(value, out);
    }
}

fn write_run(major: u8, bytes: &[u8], out: &mut Vec<u8>) {
    head::push_head(out, major, bytes.len() as u64);
    out.extend_from_slice(bytes);
}
