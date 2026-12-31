// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;
use std::sync::Arc;

use purrack_exchange::Fetched;
use purrack_exchange::header::{HeaderError, Link, link};
use purrdf_iri::Iri;
use purrdf_rdf::{RdfDataset, classify, parse_dataset};

use crate::access::{WacAllow, wac_allow};
use crate::client::{canonical, without_userinfo};
use crate::error::ReadError;
use crate::vocab;

/// The response for one resource, with its body as it came.
///
/// [`Debug`](fmt::Debug) leaves out the values of the header fields and the bytes of the
/// body, which can be private.
#[derive(Clone)]
pub struct Resource {
    url: Iri,
    response: Fetched,
    links: Vec<Link>,
    link_faults: Vec<HeaderError>,
}

impl fmt::Debug for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers = self.response.headers.iter();
        let names: Vec<&str> = headers.map(|(name, _)| name.as_str()).collect();
        f.debug_struct("Resource")
            .field("url", &self.url())
            .field("status", &self.status())
            .field("header_names", &names)
            .field("body_length", &self.body().len())
            .finish_non_exhaustive()
    }
}

impl Resource {
    /// `url` is the URL that answered, without a fragment.
    pub(crate) fn new(url: Iri, response: Fetched) -> Self {
        let mut links = Vec::new();
        let mut link_faults = Vec::new();
        for line in lines(&response, "link") {
            match link(line) {
                Ok(more) => links.extend(more),
                Err(fault) => link_faults.push(fault),
            }
        }
        Self {
            url,
            response,
            links,
            link_faults,
        }
    }

    /// The URL that answered, as the host reports it. It is the one that was asked for,
    /// since the host follows no redirect.
    #[must_use]
    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    pub(crate) const fn iri(&self) -> &Iri {
        &self.url
    }

    /// The status code of the response, such as 200.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.response.status
    }

    /// The field `Content-Type` as it was written.
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// The bytes of the resource, whatever its media type is. They are all of its bytes,
    /// except in a [`ReadError::Status`] and in the answer to a write: the body of such an
    /// answer is empty if it was over the limit of the request.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.response.body
    }

    /// The first value of the response header field `name`, in any case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        lines(&self.response, name).next()
    }

    /// The value of each line of the response header field `name`, in any case.
    pub fn header_lines<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        lines(&self.response, name)
    }

    /// The links in the header fields, without those of a malformed line.
    #[must_use]
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// One fault for each malformed line of the field `Link`. If there is one, a
    /// link that is absent may stand in that line.
    #[must_use]
    pub fn link_faults(&self) -> &[HeaderError] {
        &self.link_faults
    }

    /// The URLs to which this resource has the link relation `rel`, such as
    /// `acl` or `describedby`.
    ///
    /// This is the only way to find an auxiliary resource. Its URL follows no
    /// pattern, and it can be on another host.
    ///
    /// # Errors
    /// [`ReadError::Link`] if a target does not resolve.
    pub fn related(&self, rel: &str) -> Result<Vec<String>, ReadError> {
        self.links_with(rel)
            .map(|link| match self.url.resolve(link.target()) {
                Ok(url) => Ok(url.into_text()),
                Err(error) => Err(ReadError::Link {
                    target: without_userinfo(link.target()),
                    error,
                }),
            })
            .collect()
    }

    /// Whether the server says that this resource is the root of a storage.
    #[must_use]
    pub fn is_storage(&self) -> bool {
        self.links_with("type")
            .any(|link| link.target() == vocab::STORAGE_CLASS)
    }

    /// The links from this resource with the relation `rel`. A link with an anchor
    /// counts only if the anchor is the URL of this resource.
    fn links_with(&self, rel: &str) -> impl Iterator<Item = &Link> {
        self.links.iter().filter(move |link| {
            link.has_relation(rel) && link.anchor().is_none_or(|anchor| self.is_named_by(anchor))
        })
    }

    /// Whether `reference` resolves to the URL of this resource. A fragment names
    /// another resource.
    fn is_named_by(&self, reference: &str) -> bool {
        self.url.resolve(reference).is_ok_and(|url| {
            let url = url.into_text();
            !url.contains('#') && canonical(&url).as_deref() == Some(self.url())
        })
    }

    /// The field `WAC-Allow`, or `None` if no line of it is well formed.
    #[must_use]
    pub fn wac_allow(&self) -> Option<WacAllow> {
        let lines = lines(&self.response, "wac-allow").filter_map(|line| wac_allow(line).ok());
        lines.reduce(|mut all, line| {
            all.join(line);
            all
        })
    }

    /// Read the body as RDF, with the URL of this resource as its base.
    ///
    /// # Errors
    /// [`ReadError::NotRdf`] if the media type is not one of RDF, and
    /// [`ReadError::Document`] if the body does not follow it.
    pub fn dataset(&self) -> Result<Arc<RdfDataset>, ReadError> {
        let media_type = self.media_type();
        let Some(media_type) = media_type.filter(|name| classify(name).is_ok()) else {
            return Err(ReadError::NotRdf {
                url: self.url().to_owned(),
                media_type: media_type.map(str::to_owned),
            });
        };
        parse_dataset(self.body(), media_type, Some(self.url())).map_err(|diagnostic| {
            ReadError::Document {
                url: self.url().to_owned(),
                media_type: media_type.to_owned(),
                diagnostic: Box::new(diagnostic),
            }
        })
    }
}

/// The value of each line of the header field `name`, in any case.
pub(crate) fn lines<'a, 'n>(
    response: &'a Fetched,
    name: &'n str,
) -> impl Iterator<Item = &'a str> + use<'a, 'n> {
    let headers = response.headers.iter();
    headers
        .filter(move |(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
