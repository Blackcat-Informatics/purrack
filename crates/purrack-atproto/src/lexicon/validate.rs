// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Validating records.

use std::collections::BTreeSet;

use purrdf_text::unicode::grapheme_bounds;

use super::error::{ValidationError, Violation};
use super::format::is_cid;
use super::schema::{Bounds, Definition, KeyType, ObjectSchema, Schema, StringSchema};
use super::{Catalog, TypeRef, plain_object};
use crate::data::{Data, Object};
use crate::syntax::{Nsid, RecordKey, is_nsid};
use crate::tid::Tid;

type Result<T> = core::result::Result<T, ValidationError>;

/// What a successful validation leaves open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The types whose values were not validated: those that the catalog lacks,
    /// those outside an open union, and those in a field that the schema calls
    /// `unknown` or does not name.
    ///
    /// Within such a value, no further type is listed. A `$type` that is not the
    /// name of a definition counts as no type.
    pub unvalidated: BTreeSet<TypeRef>,
    /// Whether a blob has the deprecated form of `cid` and `mimeType`, which
    /// states no size. Such a form is read but must not be written.
    pub legacy_blob: bool,
}

impl Report {
    /// Whether every part of the record that has a type was validated.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.unvalidated.is_empty()
    }
}

impl Catalog {
    /// Validate a record under the Lexicon of its collection.
    ///
    /// Fields that the schema does not name are no error. The work grows with
    /// the size of the record and not with the number of schemas that refer to
    /// each other.
    ///
    /// # Errors
    /// [`ValidationError`] for the first rule that the record breaks. A type
    /// that the catalog lacks is no error and is named in the [`Report`].
    pub fn validate_record(
        &self,
        collection: &Nsid,
        key: &RecordKey,
        record: &Object,
    ) -> Result<Report> {
        if record.type_name() != Some(collection.as_str()) {
            return Err(ValidationError::from(Violation::TypeName).within("$type"));
        }
        let mut validator = Validator {
            catalog: self,
            report: Report::default(),
        };
        let name = TypeRef::main(collection.clone());
        match self.definition(&name) {
            Some(Definition::Record { key: form, object }) => {
                ensure(form.accepts(key), Violation::RecordKey)?;
                validator.object(object, record)?;
            }
            Some(_) => return Err(Violation::Definition(name).into()),
            None => {
                validator.report.unvalidated.insert(name);
            }
        }
        Ok(validator.report)
    }
}

impl KeyType {
    fn accepts(&self, key: &RecordKey) -> bool {
        match self {
            Self::Any => true,
            Self::Tid => key.as_str().parse::<Tid>().is_ok(),
            Self::Nsid => is_nsid(key.as_str()),
            Self::Literal(literal) => key.as_str() == literal,
        }
    }
}

struct Validator<'a> {
    catalog: &'a Catalog,
    report: Report,
}

fn ensure(condition: bool, violation: Violation) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(violation.into())
    }
}

impl Validator<'_> {
    /// Validate one value.
    ///
    /// A reference leads to a definition that is no reference itself, and every
    /// other step goes down into the data. The recursion is therefore bounded by
    /// the depth of the data.
    fn value(&mut self, schema: &Schema, data: &Data) -> Result<()> {
        match (schema, data) {
            (Schema::Boolean { constant }, Data::Bool(value)) => ensure(
                constant.is_none_or(|constant| constant == *value),
                Violation::NotListed,
            ),
            (Schema::Integer { range, listed }, Data::Integer(value)) => {
                ensure(range.holds(value), Violation::Range)?;
                let known = listed.as_ref().is_none_or(|listed| listed.contains(value));
                ensure(known, Violation::NotListed)
            }
            (Schema::String(schema), Data::String(text)) => string(schema, text),
            (Schema::Bytes(length), Data::Bytes(bytes)) => holds(length, bytes.len()),
            (Schema::CidLink, Data::Link(_)) => Ok(()),
            (
                Schema::Array {
                    items: schema,
                    length,
                },
                Data::Array(items),
            ) => {
                holds(length, items.len())?;
                for (at, item) in items.iter().enumerate() {
                    self.value(schema, item)
                        .map_err(|error| error.within(at.to_string()))?;
                }
                Ok(())
            }
            (Schema::Object(schema), data) => {
                let object = plain_object(data).ok_or(Violation::Type("object"))?;
                self.object(schema, object)
            }
            (Schema::Blob { accept, max_size }, Data::Object(object)) => {
                self.blob(accept.as_deref(), *max_size, object)
            }
            (Schema::Ref(name), data) => self.reference(name, data),
            (Schema::Union { refs, closed }, data) => self.union(refs, *closed, data),
            (Schema::Unknown, data) => {
                ensure(plain_object(data).is_some(), Violation::Type("unknown"))?;
                self.leave(data);
                Ok(())
            }
            (schema, _) => Err(Violation::Type(schema.name()).into()),
        }
    }

    fn object(&mut self, schema: &ObjectSchema, object: &Object) -> Result<()> {
        // Each name that is found is a field of the data, so the size of the
        // data bounds this loop as well as the next one.
        for name in &schema.required {
            if object.get(name).is_none() {
                return Err(ValidationError::from(Violation::Missing).within(name));
            }
        }
        for (name, data) in object.entries() {
            let Some(property) = schema.properties.get(name) else {
                self.leave(data);
                continue;
            };
            if property.nullable && *data == Data::Null {
                continue;
            }
            self.value(&property.schema, data)
                .map_err(|error| error.within(name))?;
        }
        Ok(())
    }

    /// Report the outermost types in a value that no schema describes.
    fn leave(&mut self, data: &Data) {
        match data {
            Data::Array(items) => {
                for item in items {
                    self.leave(item);
                }
            }
            Data::Object(object) => {
                if let Some(name) = object.type_name().and_then(TypeRef::in_data) {
                    self.report.unvalidated.insert(name);
                } else {
                    self.leave_fields(object);
                }
            }
            _ => {}
        }
    }

    fn leave_fields(&mut self, object: &Object) {
        for (_, data) in object.entries() {
            self.leave(data);
        }
    }

    fn reference(&mut self, name: &TypeRef, data: &Data) -> Result<()> {
        match self.catalog.definition(name) {
            None => {
                self.report.unvalidated.insert(name.clone());
                Ok(())
            }
            Some(Definition::Value(schema)) => self.value(schema, data),
            Some(Definition::Record { object: schema, .. }) => {
                let object = plain_object(data).ok_or(Violation::Type("record"))?;
                if object.type_name().and_then(TypeRef::in_data).as_ref() != Some(name) {
                    return Err(ValidationError::from(Violation::TypeName).within("$type"));
                }
                self.object(schema, object)
            }
            Some(Definition::Token | Definition::Service) => {
                Err(Violation::Definition(name.clone()).into())
            }
        }
    }

    fn union(&mut self, refs: &BTreeSet<TypeRef>, closed: bool, data: &Data) -> Result<()> {
        let object = plain_object(data).ok_or(Violation::Type("union"))?;
        let name = object
            .type_name()
            .and_then(TypeRef::in_data)
            .ok_or_else(|| ValidationError::from(Violation::TypeName).within("$type"))?;
        if !refs.contains(&name) {
            ensure(!closed, Violation::ClosedUnion)?;
            self.report.unvalidated.insert(name);
            return Ok(());
        }
        match self.catalog.definition(&name) {
            Some(
                Definition::Value(Schema::Object(schema))
                | Definition::Record { object: schema, .. },
            ) => self.object(schema, object),
            Some(_) => Err(Violation::Definition(name).into()),
            None => {
                self.report.unvalidated.insert(name);
                Ok(())
            }
        }
    }

    fn blob(
        &mut self,
        accept: Option<&[String]>,
        max_size: Option<u64>,
        object: &Object,
    ) -> Result<()> {
        let mime_type = if let Some(blob) = object.blob() {
            ensure(
                max_size.is_none_or(|max| blob.size <= max),
                Violation::BlobSize,
            )?;
            // A blob may have further fields, which no schema describes.
            self.leave_fields(object);
            blob.mime_type
        } else {
            let mime_type = legacy_mime_type(object).ok_or(Violation::Type("blob"))?;
            self.report.legacy_blob = true;
            mime_type
        };
        let accepted = accept.is_none_or(|patterns| {
            patterns
                .iter()
                .any(|pattern| matches_mime(pattern, mime_type))
        });
        ensure(accepted, Violation::MimeType)
    }
}

impl Schema {
    const fn name(&self) -> &'static str {
        match self {
            Self::Boolean { .. } => "boolean",
            Self::Integer { .. } => "integer",
            Self::String(_) => "string",
            Self::Bytes(_) => "bytes",
            Self::CidLink => "cid-link",
            Self::Array { .. } => "array",
            Self::Object(_) => "object",
            Self::Blob { .. } => "blob",
            Self::Ref(_) => "ref",
            Self::Union { .. } => "union",
            Self::Unknown => "unknown",
        }
    }
}

fn holds(length: &Bounds<u64>, len: usize) -> Result<()> {
    ensure(length.holds(&(len as u64)), Violation::Length)
}

fn string(schema: &StringSchema, text: &str) -> Result<()> {
    holds(&schema.length, text.len())?;
    let Bounds { min, max } = schema.graphemes;
    // A cluster has at least one byte, so short text needs no count for `max`.
    if min.is_some() || max.is_some_and(|max| text.len() as u64 > max) {
        let count = grapheme_bounds(text).count() as u64;
        ensure(schema.graphemes.holds(&count), Violation::Graphemes)?;
    }
    if let Some(listed) = &schema.listed {
        ensure(listed.contains(text), Violation::NotListed)?;
    }
    if let Some(format) = &schema.format {
        ensure((format.accepts)(text), Violation::Format(format.name))?;
    }
    Ok(())
}

/// The content type of a blob reference in the deprecated form, which has
/// exactly the strings `cid` and `mimeType`.
fn legacy_mime_type(object: &Object) -> Option<&str> {
    let mime_type = object.text("mimeType").filter(|text| !text.is_empty())?;
    (object.entries().len() == 2 && is_cid(object.text("cid")?)).then_some(mime_type)
}

/// Whether a content type fits a pattern. Its parameters do not count.
fn matches_mime(pattern: &str, mime_type: &str) -> bool {
    let essence = mime_type.split(';').next().unwrap_or_default().trim_end();
    match (pattern.split_once('/'), essence.split_once('/')) {
        (Some((kind, subtype)), Some((actual_kind, actual_subtype))) => {
            (kind == "*" || kind.eq_ignore_ascii_case(actual_kind))
                && (subtype == "*" || subtype.eq_ignore_ascii_case(actual_subtype))
        }
        _ => false,
    }
}
