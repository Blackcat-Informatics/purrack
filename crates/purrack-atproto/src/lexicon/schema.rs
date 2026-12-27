// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Reading schemas.

use std::collections::{BTreeMap, BTreeSet};

use super::error::LexiconError;
use super::format::{self, Format, is_language};
use super::{MAIN, TypeRef};
use crate::data::{Data, Object};
use crate::syntax::{Nsid, is_nsid, is_record_key};

type Result<T> = core::result::Result<T, LexiconError>;

/// What a name in a Lexicon stands for.
#[derive(Clone, Debug)]
pub(super) enum Definition {
    Record {
        key: KeyType,
        object: ObjectSchema,
    },
    Value(Schema),
    /// A name without a value.
    Token,
    /// An endpoint, a permission set or a space type. No record holds one.
    Service,
}

/// The form of the record keys in a collection.
#[derive(Clone, Debug)]
pub(super) enum KeyType {
    Any,
    Tid,
    Nsid,
    Literal(String),
}

#[derive(Clone, Debug)]
pub(super) enum Schema {
    Boolean {
        constant: Option<bool>,
    },
    Integer {
        range: Bounds<i64>,
        listed: Option<BTreeSet<i64>>,
    },
    String(Box<StringSchema>),
    Bytes(Bounds<u64>),
    CidLink,
    Array {
        items: Box<Self>,
        length: Bounds<u64>,
    },
    Object(ObjectSchema),
    Blob {
        accept: Option<Vec<String>>,
        max_size: Option<u64>,
    },
    Ref(TypeRef),
    Union {
        refs: BTreeSet<TypeRef>,
        closed: bool,
    },
    Unknown,
}

#[derive(Clone, Debug)]
pub(super) struct StringSchema {
    pub(super) format: Option<Format>,
    pub(super) length: Bounds<u64>,
    pub(super) graphemes: Bounds<u64>,
    pub(super) listed: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug)]
pub(super) struct ObjectSchema {
    pub(super) properties: BTreeMap<String, Property>,
    pub(super) required: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub(super) struct Property {
    pub(super) schema: Schema,
    pub(super) nullable: bool,
}

/// An inclusive range, open where no bound is given.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bounds<T> {
    pub(super) min: Option<T>,
    pub(super) max: Option<T>,
}

impl<T: PartialOrd> Bounds<T> {
    fn new(min: Option<T>, max: Option<T>) -> Result<Self> {
        if let (Some(min), Some(max)) = (&min, &max)
            && min > max
        {
            return Err(LexiconError::new("the minimum exceeds the maximum"));
        }
        Ok(Self { min, max })
    }

    pub(super) fn holds(&self, value: &T) -> bool {
        self.min.as_ref().is_none_or(|min| value >= min)
            && self.max.as_ref().is_none_or(|max| value <= max)
    }
}

/// Read a value of one kind, or say what was expected.
trait Field<'a>: Sized {
    const EXPECTED: &'static str;
    fn read(data: &'a Data) -> Option<Self>;
}

macro_rules! field {
    ($type:ty, $expected:literal, $pattern:pat => $value:expr) => {
        impl<'a> Field<'a> for $type {
            const EXPECTED: &'static str = $expected;
            fn read(data: &'a Data) -> Option<Self> {
                match data {
                    $pattern => $value,
                    _ => None,
                }
            }
        }
    };
}

field!(bool, "expected a boolean", Data::Bool(value) => Some(*value));
field!(i64, "expected an integer", Data::Integer(value) => Some(*value));
field!(u64, "expected a nonnegative integer", Data::Integer(value) => u64::try_from(*value).ok());
field!(&'a str, "expected a string", Data::String(text) => Some(text));
field!(&'a [Data], "expected an array", Data::Array(items) => Some(items));
field!(&'a Object, "expected an object", Data::Object(object) => Some(object));

fn optional<'a, T: Field<'a>>(object: &'a Object, name: &str) -> Result<Option<T>> {
    object
        .get(name)
        .map(|data| T::read(data).ok_or_else(|| LexiconError::new(T::EXPECTED).within(name)))
        .transpose()
}

fn required<'a, T: Field<'a>>(object: &'a Object, name: &str) -> Result<T> {
    optional(object, name)?.ok_or_else(|| LexiconError::new("the field is required").within(name))
}

/// Read an optional array whose items are all of one kind.
fn list<'a, T: Field<'a>>(object: &'a Object, name: &str) -> Result<Option<Vec<T>>> {
    let Some(items) = optional::<&[Data]>(object, name)? else {
        return Ok(None);
    };
    let items = items.iter().enumerate().map(|(at, item)| {
        T::read(item).ok_or_else(|| {
            LexiconError::new(T::EXPECTED)
                .within(at.to_string())
                .within(name)
        })
    });
    items.collect::<Result<_>>().map(Some)
}

fn names(object: &Object, name: &str) -> Result<BTreeSet<String>> {
    let names = list::<&str>(object, name)?.unwrap_or_default();
    Ok(names.into_iter().map(str::to_owned).collect())
}

fn ensure(condition: bool, name: &str, problem: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(LexiconError::new(problem).within(name))
    }
}

/// Read a whole document: its name and its definitions.
pub(super) fn read_document(document: &Object) -> Result<(Nsid, BTreeMap<String, Definition>)> {
    let published = document
        .type_name()
        .is_none_or(|name| name == "com.atproto.lexicon.schema");
    ensure(published, "$type", "the record is not a Lexicon")?;
    let version: i64 = required(document, "lexicon")?;
    ensure(
        version == 1,
        "lexicon",
        "only version 1 of the language is supported",
    )?;
    optional::<&str>(document, "description")?;
    let id = Nsid::new(required::<&str>(document, "id")?)
        .ok()
        .ok_or_else(|| LexiconError::new("expected an NSID").within("id"))?;
    let defs: &Object = required(document, "defs")?;
    ensure(
        !defs.entries().is_empty(),
        "defs",
        "a Lexicon needs a definition",
    )?;
    let definitions = defs.entries().iter().map(|(name, _)| {
        // The name must be one that a reference can spell.
        reference(&format!("#{name}"), &id, name)
            .and_then(|_| required(defs, name))
            .and_then(|object| definition(name, object, &id).map_err(|error| error.within(name)))
            .map(|definition| (name.clone(), definition))
            .map_err(|error| error.within("defs"))
    });
    let definitions = definitions.collect::<Result<_>>()?;
    Ok((id, definitions))
}

fn definition(name: &str, object: &Object, base: &Nsid) -> Result<Definition> {
    optional::<&str>(object, "description")?;
    let kind = required(object, "type")?;
    let primary = matches!(
        kind,
        "record" | "query" | "procedure" | "subscription" | "permission-set" | "space"
    );
    ensure(
        !primary || name == MAIN,
        "type",
        "only the definition main can have this type",
    )?;
    match kind {
        "record" => {
            let body: &Object = required(object, "record")?;
            let kind: &str = required(body, "type").map_err(|error| error.within("record"))?;
            ensure(kind == "object", "record", "a record is an object")?;
            Ok(Definition::Record {
                key: key_type(object)?,
                object: object_schema(body, base).map_err(|error| error.within("record"))?,
            })
        }
        "query" | "procedure" | "subscription" => {
            endpoint(kind, object, base).map(|()| Definition::Service)
        }
        "permission-set" => permission_set(object).map(|()| Definition::Service),
        "space" => space(object).map(|()| Definition::Service),
        "token" => Ok(Definition::Token),
        "ref" | "union" | "unknown" => {
            Err(LexiconError::new("a definition cannot have this type").within("type"))
        }
        _ => schema(object, base).map(Definition::Value),
    }
}

fn key_type(object: &Object) -> Result<KeyType> {
    match required(object, "key")? {
        "any" => Ok(KeyType::Any),
        "tid" => Ok(KeyType::Tid),
        "nsid" => Ok(KeyType::Nsid),
        text => match text
            .strip_prefix("literal:")
            .filter(|key| is_record_key(key))
        {
            Some(key) => Ok(KeyType::Literal(key.to_owned())),
            None => Err(LexiconError::new("unknown type of record key").within("key")),
        },
    }
}

fn bounds(object: &Object, min: &str, max: &str) -> Result<Bounds<u64>> {
    Bounds::new(optional(object, min)?, optional(object, max)?)
}

fn schema(object: &Object, base: &Nsid) -> Result<Schema> {
    optional::<&str>(object, "description")?;
    Ok(match required(object, "type")? {
        "boolean" => {
            let constant = optional(object, "const")?;
            default::<bool>(object, constant.is_some())?;
            Schema::Boolean { constant }
        }
        "integer" => {
            let constant = optional::<i64>(object, "const")?;
            default::<i64>(object, constant.is_some())?;
            let listed = list(object, "enum")?.map(BTreeSet::from_iter);
            Schema::Integer {
                range: Bounds::new(optional(object, "minimum")?, optional(object, "maximum")?)?,
                listed: narrow(constant, listed)?,
            }
        }
        "string" => Schema::String(Box::new(string(object)?)),
        "bytes" => Schema::Bytes(bounds(object, "minLength", "maxLength")?),
        "cid-link" => Schema::CidLink,
        "array" => {
            let items = schema(required(object, "items")?, base);
            Schema::Array {
                items: Box::new(items.map_err(|error| error.within("items"))?),
                length: bounds(object, "minLength", "maxLength")?,
            }
        }
        "object" => Schema::Object(object_schema(object, base)?),
        "blob" => Schema::Blob {
            accept: accept(object)?,
            max_size: optional(object, "maxSize")?,
        },
        "ref" => Schema::Ref(reference(required(object, "ref")?, base, "ref")?),
        "union" => {
            required::<&[Data]>(object, "refs")?;
            let refs = list::<&str>(object, "refs")?.unwrap_or_default();
            let refs = refs.into_iter().map(|text| reference(text, base, "refs"));
            let refs = refs.collect::<Result<BTreeSet<_>>>()?;
            let closed = optional(object, "closed")?.unwrap_or(false);
            ensure(
                !(closed && refs.is_empty()),
                "refs",
                "a closed union needs a type",
            )?;
            Schema::Union { refs, closed }
        }
        "unknown" => Schema::Unknown,
        _ => return Err(LexiconError::new("a value cannot have this type").within("type")),
    })
}

fn string(object: &Object) -> Result<StringSchema> {
    let constant = optional::<&str>(object, "const")?;
    default::<&str>(object, constant.is_some())?;
    list::<&str>(object, "knownValues")?;
    let listed = object
        .get("enum")
        .map(|_| names(object, "enum"))
        .transpose()?;
    let format = optional::<&str>(object, "format")?.map(|name| {
        format::find(name)
            .ok_or_else(|| LexiconError::new("unknown string format").within("format"))
    });
    Ok(StringSchema {
        format: format.transpose()?,
        length: bounds(object, "minLength", "maxLength")?,
        graphemes: bounds(object, "minGraphemes", "maxGraphemes")?,
        listed: narrow(constant.map(str::to_owned), listed)?,
    })
}

/// Check that a default has the right type and stands beside no constant.
fn default<'a, T: Field<'a>>(object: &'a Object, constant: bool) -> Result<()> {
    let default = optional::<T>(object, "default")?;
    ensure(
        !(constant && default.is_some()),
        "default",
        "a constant has no default",
    )
}

/// Join a constant and a list of values into one list.
fn narrow<T: Ord>(constant: Option<T>, listed: Option<BTreeSet<T>>) -> Result<Option<BTreeSet<T>>> {
    let Some(constant) = constant else {
        return Ok(listed);
    };
    let known = listed.is_none_or(|listed| listed.contains(&constant));
    ensure(
        known,
        "const",
        "the constant is not one of the listed values",
    )?;
    Ok(Some(BTreeSet::from([constant])))
}

fn reference(text: &str, base: &Nsid, field: &str) -> Result<TypeRef> {
    TypeRef::in_schema(text, base)
        .ok()
        .ok_or_else(|| LexiconError::new("expected the name of a definition").within(field))
}

fn object_schema(object: &Object, base: &Nsid) -> Result<ObjectSchema> {
    let required_names = names(object, "required")?;
    let nullable = names(object, "nullable")?;
    let fields: &Object = required(object, "properties")?;
    ensure(
        required_names.iter().all(|name| fields.get(name).is_some()),
        "required",
        "a required field is not among the properties",
    )?;
    let properties = fields.entries().iter().map(|(name, _)| {
        let property = required(fields, name)
            .and_then(|object| schema(object, base).map_err(|error| error.within(name)))
            .map_err(|error| error.within("properties"))?;
        Ok((
            name.clone(),
            Property {
                schema: property,
                nullable: nullable.contains(name),
            },
        ))
    });
    Ok(ObjectSchema {
        properties: properties.collect::<Result<_>>()?,
        required: required_names,
    })
}

/// Read the accepted content types. Only a whole subtype can be a wildcard.
fn accept(object: &Object) -> Result<Option<Vec<String>>> {
    let Some(patterns) = list::<&str>(object, "accept")? else {
        return Ok(None);
    };
    for pattern in &patterns {
        let valid = pattern.split_once('/').is_some_and(|(kind, subtype)| {
            !kind.is_empty()
                && !subtype.is_empty()
                && (!kind.contains('*') || *pattern == "*/*")
                && (!subtype.contains('*') || subtype == "*")
        });
        ensure(
            valid,
            "accept",
            "expected a content type or a pattern such as image/*",
        )?;
    }
    Ok(Some(patterns.into_iter().map(str::to_owned).collect()))
}

/// Check the schemas of an endpoint.
fn endpoint(kind: &str, object: &Object, base: &Nsid) -> Result<()> {
    if let Some(parameters) = optional(object, "parameters")? {
        params(parameters, base).map_err(|error| error.within("parameters"))?;
    }
    for name in ["input", "output"] {
        let Some(body) = optional::<&Object>(object, name)? else {
            continue;
        };
        let permitted = kind == "procedure" || (kind == "query" && name == "output");
        ensure(permitted, name, "this endpoint cannot have this body")?;
        required::<&str>(body, "encoding")
            .and_then(|_| optional(body, "schema"))
            .and_then(|schema| schema.map(|object| body_schema(object, base)).transpose())
            .map_err(|error| error.within(name))?;
    }
    if kind == "subscription" {
        let message: &Object = required(object, "message")?;
        let schema = required(message, "schema").and_then(|object| body_schema(object, base));
        let schema = schema.map_err(|error| error.within("message"))?;
        ensure(
            matches!(schema, Schema::Union { .. }),
            "message",
            "a message is a union",
        )?;
    }
    for error in list::<&Object>(object, "errors")?.unwrap_or_default() {
        let name: &str = required(error, "name").map_err(|error| error.within("errors"))?;
        let word = !name.is_empty() && !name.contains(char::is_whitespace);
        ensure(word, "errors", "the name of an error is one word")?;
    }
    Ok(())
}

fn body_schema(object: &Object, base: &Nsid) -> Result<Schema> {
    let schema = schema(object, base).map_err(|error| error.within("schema"))?;
    let permitted = matches!(
        schema,
        Schema::Object(_) | Schema::Ref(_) | Schema::Union { .. }
    );
    ensure(permitted, "schema", "a body is an object, a ref or a union")?;
    Ok(schema)
}

/// Check the parameters of an endpoint, which are scalars or arrays of them.
fn params(object: &Object, base: &Nsid) -> Result<()> {
    let kind: &str = required(object, "type")?;
    ensure(kind == "params", "type", "expected the type params")?;
    for (name, property) in object_schema(object, base)?.properties {
        let item = match property.schema {
            Schema::Array { items, .. } => *items,
            schema => schema,
        };
        let scalar = matches!(
            item,
            Schema::Boolean { .. } | Schema::Integer { .. } | Schema::String(_)
        );
        ensure(
            scalar,
            &name,
            "a parameter is a scalar or an array of scalars",
        )
        .map_err(|error| error.within("properties"))?;
    }
    Ok(())
}

fn nsids(object: &Object, name: &str, wildcard: bool) -> Result<()> {
    let names = list::<&str>(object, name)?.unwrap_or_default();
    ensure(!names.is_empty(), name, "expected at least one NSID")?;
    let valid = names
        .iter()
        .all(|&text| is_nsid(text) || (wildcard && text == "*"));
    ensure(valid, name, "expected only NSIDs")
}

/// Check the texts for people, and their translations.
fn titles(object: &Object) -> Result<()> {
    for name in ["title", "detail"] {
        optional::<&str>(object, name)?;
        let name = format!("{name}:lang");
        let Some(texts) = optional::<&Object>(object, &name)? else {
            continue;
        };
        for (tag, _) in texts.entries() {
            required::<&str>(texts, tag).map_err(|error| error.within(&*name))?;
            ensure(is_language(tag), &name, "expected a language tag")?;
        }
    }
    Ok(())
}

/// Check the form of a permission set.
///
/// Whatever interprets the permissions must ignore each one that it does not
/// fully understand. Loading therefore refuses only a wrong form, and accepts an
/// unknown resource and the wildcard for `lxm`.
fn permission_set(object: &Object) -> Result<()> {
    titles(object)?;
    required::<&[Data]>(object, "permissions")?;
    let permissions = list::<&Object>(object, "permissions")?.unwrap_or_default();
    for (at, entry) in permissions.into_iter().enumerate() {
        permission(entry).map_err(|error| error.within(at.to_string()).within("permissions"))?;
    }
    Ok(())
}

fn permission(object: &Object) -> Result<()> {
    let kind: &str = required(object, "type")?;
    ensure(kind == "permission", "type", "expected the type permission")?;
    match required(object, "resource")? {
        "repo" => {
            let actions = names(object, "action")?;
            let known = |action: &String| ["create", "update", "delete"].contains(&&**action);
            ensure(actions.iter().all(known), "action", "unknown action")?;
            nsids(object, "collection", false)
        }
        "rpc" => {
            let inherits = optional(object, "inheritAud")?.unwrap_or(false);
            let audience = optional::<&str>(object, "aud")?;
            ensure(
                inherits || audience.is_some(),
                "aud",
                "the field is required",
            )?;
            nsids(object, "lxm", true)
        }
        _ => Ok(()),
    }
}

fn space(object: &Object) -> Result<()> {
    titles(object)?;
    key_type(object)?;
    nsids(object, "collections", false)
}
