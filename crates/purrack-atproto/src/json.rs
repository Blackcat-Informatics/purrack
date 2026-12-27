// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The JSON form of the data model.

use core::fmt::Write as _;
use core::mem;

use purrdf_lex::json::{self, ErrorKind, Exponent, Number, Value};
use purrdf_lex::json_escape::{JsonEscapes, push_string};

use crate::data::{Data, Limits, Object};
use crate::error::DataError;
use crate::radix;

impl Object {
    /// Decode one object from JSON.
    ///
    /// A number such as `1.0` is the integer that it equals.
    ///
    /// # Errors
    /// [`DataError`] for text that is not AT Protocol data, for a repeated
    /// name, and for input beyond `limits`.
    pub fn from_json(text: &str, limits: Limits) -> Result<Self, DataError> {
        limits.admit(text.len())?;
        let bounds = json::Limits {
            max_depth: limits.decoder_depth(),
            unique_members: true,
            ..json::Limits::DEFAULT
        };
        let value = json::read_with(text, bounds).map_err(|error| match error.kind() {
            ErrorKind::Depth { .. } => DataError::TooDeep {
                limit: limits.max_depth,
            },
            _ => DataError::Json(error),
        })?;
        match read(value, limits, limits.max_depth)? {
            Data::Object(object) => Ok(object),
            _ => Err(DataError::NotAnObject),
        }
    }

    /// Encode this object as compact JSON.
    ///
    /// The encoder uses the call stack once for each level of nesting. Decoded
    /// objects are bounded by [`Limits::max_depth`].
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        write_object(self, &mut out);
        out
    }
}

/// Convert a JSON value with `room` for further open arrays and objects.
fn read(mut value: Value, limits: Limits, room: u8) -> Result<Data, DataError> {
    let inner = || {
        room.checked_sub(1).ok_or(DataError::TooDeep {
            limit: limits.max_depth,
        })
    };
    Ok(match &mut value {
        Value::Null => Data::Null,
        Value::Bool(value) => Data::Bool(*value),
        Value::Number(number) => Data::Integer(integer(number)?),
        Value::String(text) => Data::String(mem::take(text)),
        Value::Array(items) => {
            let room = inner()?;
            let items = mem::take(items)
                .into_iter()
                .map(|item| read(item, limits, room));
            Data::Array(items.collect::<Result<_, _>>()?)
        }
        Value::Object(object) => {
            if let Some(link) = sole(object, "$link")? {
                let cid = link.as_str().ok_or(DataError::InvalidLink)?;
                return Ok(Data::Link(cid.parse()?));
            }
            if let Some(bytes) = sole(object, "$bytes")? {
                let bytes = bytes.as_str().and_then(radix::read_base64);
                return Ok(Data::Bytes(bytes.ok_or(DataError::InvalidBytes)?));
            }
            let room = inner()?;
            let entries = mem::take(object)
                .into_members()
                .into_iter()
                .map(|(key, value)| Ok((key, read(value, limits, room)?)));
            Data::Object(Object::new(entries.collect::<Result<_, DataError>>()?)?)
        }
    })
}

/// The value of `key`, which admits no other key beside it.
fn sole<'a>(object: &'a json::Object, key: &'static str) -> Result<Option<&'a Value>, DataError> {
    match object.get(key) {
        Some(_) if object.len() > 1 => Err(DataError::ReservedKey(key)),
        value => Ok(value),
    }
}

/// The integer that a JSON number equals.
fn integer(number: &Number) -> Result<i64, DataError> {
    if let Some(value) = number.as_i64() {
        return Ok(value);
    }
    let decimal = number.decimal();
    let scale = match decimal.exponent() {
        // The coefficient has no trailing zero, so a negative exponent leaves
        // a fraction.
        Exponent::Small(..0) | Exponent::Large { negative: true, .. } => {
            return Err(DataError::Float);
        }
        Exponent::Small(scale) => u32::try_from(*scale).ok(),
        Exponent::Large { .. } => None,
    };
    let magnitude = scale
        .and_then(|scale| 10_i128.checked_pow(scale))
        .and_then(|scale| {
            decimal
                .coefficient()
                .parse::<i128>()
                .ok()?
                .checked_mul(scale)
        })
        .ok_or(DataError::IntegerRange)?;
    let value = if decimal.is_negative() {
        -magnitude
    } else {
        magnitude
    };
    i64::try_from(value).ok().ok_or(DataError::IntegerRange)
}

fn write(value: &Data, out: &mut String) {
    match value {
        Data::Null => out.push_str("null"),
        Data::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Data::Integer(value) => display(value, out),
        Data::String(text) => push_string(out, text, JsonEscapes::ShortForms),
        Data::Bytes(bytes) => {
            out.push_str(r#"{"$bytes":""#);
            radix::push_base64(bytes, out);
            out.push_str(r#""}"#);
        }
        Data::Link(cid) => {
            out.push_str(r#"{"$link":""#);
            display(cid, out);
            out.push_str(r#""}"#);
        }
        Data::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Data::Object(object) => write_object(object, out),
    }
}

fn write_object(object: &Object, out: &mut String) {
    out.push('{');
    for (at, (key, value)) in object.entries().iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        push_string(out, key, JsonEscapes::ShortForms);
        out.push(':');
        write(value, out);
    }
    out.push('}');
}

#[expect(clippy::expect_used, reason = "writing to a String reports no error")]
fn display(value: &dyn core::fmt::Display, out: &mut String) {
    write!(out, "{value}").expect("a String takes all text");
}
