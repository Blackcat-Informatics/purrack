// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::sync::Arc;

use purrack_exchange::header::{HeaderError, Link, link};
use purrdf_iri::Iri;
use purrdf_rdf::{RdfDataset, classify, parse_dataset};
use purrdf_sparql_eval::{HttpResponse, HttpStatus};

use crate::access::{WacAllow, wac_allow};
use crate::error::ReadError;
use crate::vocab;

/// The response for one resource, with its body as it came.
#[derive(Clone, Debug)]
pub struct Resource {
    url: Iri,
    response: HttpResponse,
    links: Vec<Link>,
    link_faults: Vec<HeaderError>,
}

impl Resource {
    /// `url` is the URL that answered, without a fragment.
    pub(crate) fn new(url: Iri, response: HttpResponse) -> Self {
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

    /// The URL that answered. After a redirect that the host followed, it
    /// differs from the one that was asked for.
    #[must_use]
    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    pub(crate) const fn iri(&self) -> &Iri {
        &self.url
    }

    pub(crate) const fn status(&self) -> HttpStatus {
        self.response.status
    }

    /// The field `Content-Type` as it was written.
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.response.header("content-type")
    }

    /// The bytes of the resource, whatever its media type is.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.response.body
    }

    /// The first value of the response header field `name`, in any case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.response.header(name)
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
        let links = self.links.iter().filter(|link| link.relates(rel));
        links
            .map(|link| match self.url.resolve(link.target()) {
                Ok(url) => Ok(url.into_text()),
                Err(error) => Err(ReadError::Link {
                    target: link.target().to_owned(),
                    error,
                }),
            })
            .collect()
    }

    /// Whether the server says that this resource is the root of a storage.
    #[must_use]
    pub fn is_storage(&self) -> bool {
        let mut links = self.links.iter();
        links.any(|link| link.relates("type") && link.target() == vocab::STORAGE_CLASS)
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
        // A query is part of the request, not of the resource, so relative
        // references resolve against the URL without it.
        let base = self
            .url()
            .split_once('?')
            .map_or(self.url(), |(base, _)| base);
        parse_dataset(self.body(), media_type, Some(base)).map_err(|diagnostic| {
            ReadError::Document {
                url: self.url().to_owned(),
                media_type: media_type.to_owned(),
                diagnostic: Box::new(diagnostic),
            }
        })
    }
}

fn lines<'a>(response: &'a HttpResponse, name: &'a str) -> impl Iterator<Item = &'a str> {
    let headers = response.headers.iter();
    headers
        .filter(move |(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
