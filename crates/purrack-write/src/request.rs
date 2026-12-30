// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The requests that write to a pod, and the outcomes that the server answers with.

use core::fmt;

use crate::patch::{Patch, PatchError};

/// The method of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `PUT`.
    Put,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// The name of the method on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// A request that a caller sends with its exchange. Nothing here sends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteRequest {
    /// The method.
    pub method: Method,
    /// The target, as an absolute URL.
    pub target: String,
    /// The header fields, in the order they are sent.
    pub headers: Vec<(String, String)>,
    /// The body, if there is one.
    pub body: Option<Vec<u8>>,
}

/// Why a request is not built. Each reason is checked before any request exists.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// The media type is not a `type/subtype` pair. Every write carries one.
    MediaType {
        /// The value as given.
        value: String,
    },
    /// The entity tag is not a strong one: it is weak, or not quoted.
    EntityTag {
        /// The value as given.
        value: String,
    },
    /// A container is created at a path that does not end in a slash.
    ContainerPath {
        /// The target as given.
        target: String,
    },
    /// The patch was refused by its own checks.
    Patch(PatchError),
    /// The server's `Accept-Patch` names no format that this crate writes.
    PatchFormat {
        /// The field as given.
        accept: String,
    },
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MediaType { value } => write!(f, "{value:?} is not a media type"),
            Self::EntityTag { value } => write!(f, "{value:?} is not a strong entity tag"),
            Self::ContainerPath { target } => {
                write!(
                    f,
                    "a container needs a path that ends in a slash: {target:?}"
                )
            }
            Self::Patch(error) => write!(f, "the patch is refused: {error}"),
            Self::PatchFormat { accept } => {
                write!(f, "the server accepts no N3 Patch: {accept:?}")
            }
        }
    }
}

impl core::error::Error for RequestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Patch(error) => Some(error),
            Self::MediaType { .. }
            | Self::EntityTag { .. }
            | Self::ContainerPath { .. }
            | Self::PatchFormat { .. } => None,
        }
    }
}

impl From<PatchError> for RequestError {
    fn from(error: PatchError) -> Self {
        Self::Patch(error)
    }
}

/// The media type must be a `type/subtype` pair of tokens with no parameter.
fn check_media_type(value: &str) -> Result<(), RequestError> {
    let token = |text: &str| {
        !text.is_empty()
            && text.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '!' | '#' | '$' | '&' | '-' | '^' | '_' | '.' | '+')
            })
    };
    match value.split_once('/') {
        Some((kind, subtype)) if token(kind) && token(subtype) => Ok(()),
        _ => Err(RequestError::MediaType {
            value: value.to_owned(),
        }),
    }
}

/// A strong entity tag: a quoted string with no `W/` prefix.
fn check_entity_tag(value: &str) -> Result<(), RequestError> {
    let quoted = value.len() >= 2 && value.starts_with('"') && value.ends_with('"');
    if quoted && !value.starts_with("W/") {
        Ok(())
    } else {
        Err(RequestError::EntityTag {
            value: value.to_owned(),
        })
    }
}

fn with_body(
    method: Method,
    target: &str,
    headers: Vec<(String, String)>,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    check_media_type(content_type)?;
    let mut headers = headers;
    headers.insert(0, ("content-type".to_owned(), content_type.to_owned()));
    Ok(WriteRequest {
        method,
        target: target.to_owned(),
        headers,
        body: Some(body),
    })
}

/// Create a resource only if none is there: `PUT` with `If-None-Match: *`.
///
/// # Errors
/// [`RequestError::MediaType`] if `content_type` is not a media type.
pub fn create(
    target: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    let headers = vec![("if-none-match".to_owned(), "*".to_owned())];
    with_body(Method::Put, target, headers, content_type, body)
}

/// Replace a resource whose strong entity tag is `etag`: `PUT` with `If-Match`.
///
/// # Errors
/// [`RequestError::EntityTag`] for a weak or unquoted tag, and [`RequestError::MediaType`]
/// for a bad media type.
pub fn replace(
    target: &str,
    etag: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    check_entity_tag(etag)?;
    let headers = vec![("if-match".to_owned(), etag.to_owned())];
    with_body(Method::Put, target, headers, content_type, body)
}

/// Create a container at a path that ends in a slash. The body is empty and holds no
/// containment triple, which the server writes itself.
///
/// # Errors
/// [`RequestError::ContainerPath`] if `target` does not end in a slash.
pub fn create_container(target: &str) -> Result<WriteRequest, RequestError> {
    if !target.ends_with('/') {
        return Err(RequestError::ContainerPath {
            target: target.to_owned(),
        });
    }
    Ok(WriteRequest {
        method: Method::Put,
        target: target.to_owned(),
        headers: vec![("if-none-match".to_owned(), "*".to_owned())],
        body: None,
    })
}

/// Delete a resource, guarded by its strong entity tag if one is given.
///
/// # Errors
/// [`RequestError::EntityTag`] for a weak or unquoted tag.
pub fn delete(target: &str, etag: Option<&str>) -> Result<WriteRequest, RequestError> {
    let mut headers = Vec::new();
    if let Some(etag) = etag {
        check_entity_tag(etag)?;
        headers.push(("if-match".to_owned(), etag.to_owned()));
    }
    Ok(WriteRequest {
        method: Method::Delete,
        target: target.to_owned(),
        headers,
        body: None,
    })
}

/// Send an N3 Patch to a resource, guarded by its strong entity tag if one is given.
///
/// The patch is checked, and written in N3, before the request exists.
///
/// # Errors
/// [`RequestError::Patch`] for a refused patch, and [`RequestError::EntityTag`] for a weak or
/// unquoted tag.
pub fn patch_request(
    target: &str,
    etag: Option<&str>,
    patch: &Patch,
) -> Result<WriteRequest, RequestError> {
    let body = patch.to_n3()?;
    let mut headers = Vec::new();
    if let Some(etag) = etag {
        check_entity_tag(etag)?;
        headers.push(("if-match".to_owned(), etag.to_owned()));
    }
    with_body(Method::Patch, target, headers, "text/n3", body.into_bytes())
}

/// The patch format to send, chosen from a server's `Accept-Patch` field.
///
/// The field lists media types separated by commas, each with optional parameters. The crate
/// writes N3 Patch only, so the field must name `text/n3`.
///
/// # Errors
/// [`RequestError::PatchFormat`] if the field does not name `text/n3`.
pub fn choose_patch_format(accept_patch: &str) -> Result<&'static str, RequestError> {
    let names_n3 = accept_patch.split(',').any(|media| {
        let kind = media.split(';').next().map_or("", str::trim);
        kind.eq_ignore_ascii_case("text/n3")
    });
    if names_n3 {
        Ok("text/n3")
    } else {
        Err(RequestError::PatchFormat {
            accept: accept_patch.to_owned(),
        })
    }
}

/// What the server answered to a write. The statuses named by the Solid Protocol are typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The write was made: a 200, 201 or 204 answer.
    Written,
    /// 409: the write conflicts with the state of the server, such as a non-empty container.
    Conflict,
    /// 412: a precondition failed, such as an `If-None-Match` on a resource that exists.
    PreconditionFailed,
    /// 422: the server refused the patch as unprocessable.
    Unprocessable,
    /// Any other status.
    Other(u16),
}

impl Outcome {
    /// The outcome of a status code.
    #[must_use]
    pub const fn from_status(status: u16) -> Self {
        match status {
            200 | 201 | 204 => Self::Written,
            409 => Self::Conflict,
            412 => Self::PreconditionFailed,
            422 => Self::Unprocessable,
            other => Self::Other(other),
        }
    }
}
