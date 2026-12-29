// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::time::Duration;

use purrdf_iri::{Iri, parse_uri};
use purrdf_sparql_eval::remote_http::DEFAULT_TIMEOUT;
use purrdf_sparql_eval::{HttpExchange, HttpExchangeRequest, HttpMethod, HttpOutcome};

use crate::container::Container;
use crate::error::ReadError;
use crate::profile::Profile;
use crate::resource::Resource;
use crate::type_index::TypeIndex;

const RDF: &str = "text/turtle, application/ld+json";
const ANY: &str = "*/*";

/// Reads pods through the HTTP exchange of the host. Each request is a `GET`
/// without credentials.
#[derive(Clone, Debug)]
pub struct Client<E> {
    exchange: E,
    timeout: Duration,
}

impl<E: HttpExchange> Client<E> {
    /// A client whose requests go through `exchange`, with the time limit that
    /// the exchange defines.
    pub const fn new(exchange: E) -> Self {
        Self {
            exchange,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Set the time limit of each request, which the host enforces.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Get a resource of any media type.
    ///
    /// # Errors
    /// [`ReadError`] if the URL is not one of HTTP, no response came, or the
    /// status is not a success.
    pub fn get(&self, url: &str) -> Result<Resource, ReadError> {
        success(self.send(&http_url(url)?, ANY)?)
    }

    /// Get a resource and ask for Turtle or JSON-LD.
    fn get_rdf(&self, url: &str) -> Result<Resource, ReadError> {
        success(self.send(&http_url(url)?, RDF)?)
    }

    /// Read what the document of a WebID says about it.
    ///
    /// # Errors
    /// [`ReadError`] if the document cannot be read as RDF.
    pub fn profile(&self, webid: &str) -> Result<Profile, ReadError> {
        self.profile_in(webid, webid)
    }

    /// Read what another document says about a WebID, such as its preferences
    /// document or one that its profile names in `see_also`.
    ///
    /// # Errors
    /// [`ReadError`] if the document cannot be read as RDF.
    pub fn profile_in(&self, webid: &str, document: &str) -> Result<Profile, ReadError> {
        http_url(webid)?;
        let dataset = self.get_rdf(document)?.dataset()?;
        Ok(Profile::read(&dataset, webid))
    }

    /// Find the storage that holds a resource, by asking for the resource and
    /// then for each container above it, until one says that it is a storage.
    ///
    /// The result is `None` if every container answered and none is a storage.
    ///
    /// # Errors
    /// [`ReadError::Status`] if no storage was found and a resource on the way
    /// refused to answer, because that one may be the storage. Any other
    /// [`ReadError`] if the host got no response.
    pub fn storage_of(&self, url: &str) -> Result<Option<String>, ReadError> {
        let first = self.send(&http_url(url)?, ANY)?;
        let start = without_query(first.iri());
        let mut refusal = None;
        let mut resource = first;
        let mut path = start.clone();
        loop {
            let here = without_query(resource.iri());
            // A redirect can lead to a storage that does not hold the resource.
            if resource.is_storage() && here.ends_with('/') && start.starts_with(&here) {
                return Ok(Some(here));
            }
            if let Err(error) = success(resource) {
                refusal.get_or_insert(error);
            }
            let Some(parent) = parent(&path) else {
                return refusal.map_or(Ok(None), Err);
            };
            path.truncate(parent);
            resource = self.send(&http_url(&path)?, ANY)?;
        }
    }

    /// List a container.
    ///
    /// # Errors
    /// [`ReadError::NotContainer`] if the path of the URL does not end in a slash,
    /// and any other [`ReadError`] if the listing cannot be read as RDF.
    pub fn container(&self, url: &str) -> Result<Container, ReadError> {
        let resource = self.get_rdf(url)?;
        let url = without_query(resource.iri());
        if !url.ends_with('/') {
            return Err(ReadError::NotContainer { url });
        }
        Ok(Container::read(&*resource.dataset()?, &url))
    }

    /// Read a type index, whose URL the [`Profile`] gives.
    ///
    /// # Errors
    /// [`ReadError`] if the document cannot be read as RDF.
    pub fn type_index(&self, url: &str) -> Result<TypeIndex, ReadError> {
        Ok(TypeIndex::read(&*self.get_rdf(url)?.dataset()?))
    }

    /// Get the response for `url`, whatever its status is.
    fn send(&self, url: &Iri, accept: &str) -> Result<Resource, ReadError> {
        let target = without_fragment(url);
        let request = HttpExchangeRequest {
            method: HttpMethod::Get,
            target,
            fixed_headers: &[("accept", accept)],
            profile_headers: &[],
            body: &[],
            timeout: self.timeout,
            stop: None,
        };
        match self.exchange.exchange(request) {
            Ok(HttpOutcome::Response(response)) => {
                let answered = http_url(response.final_url.as_deref().unwrap_or(target))?;
                let answered = http_url(without_fragment(&answered))?;
                Ok(Resource::new(answered, response))
            }
            Ok(_) => Err(ReadError::NoResponse {
                url: target.to_owned(),
            }),
            Err(failure) => Err(ReadError::Exchange {
                url: target.to_owned(),
                failure,
            }),
        }
    }
}

fn success(resource: Resource) -> Result<Resource, ReadError> {
    if resource.status().is_success() {
        return Ok(resource);
    }
    Err(ReadError::Status {
        url: resource.url().to_owned(),
        status: resource.status(),
        location: resource.header("location").map(str::to_owned),
    })
}

fn http_url(url: &str) -> Result<Iri, ReadError> {
    let is_http = |url: &Iri| {
        let scheme = url.scheme().unwrap_or_default();
        let is_http = ["http", "https"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s));
        is_http && url.authority().is_some_and(|host| !host.is_empty())
    };
    let parsed = parse_uri(url).ok().filter(is_http);
    parsed.ok_or_else(|| ReadError::Url {
        url: url.to_owned(),
    })
}

fn without_fragment(url: &Iri) -> &str {
    let url = url.as_str();
    url.split_once('#').map_or(url, |(document, _)| document)
}

/// The URL up to the end of its path.
fn without_query(url: &Iri) -> String {
    let url = url.as_str();
    url.split(['?', '#']).next().unwrap_or(url).to_owned()
}

/// The length of the URL of the container that holds `url`, or `None` at the root.
fn parent(url: &str) -> Option<usize> {
    let path = url.find("://")? + 3;
    let path = path + url.get(path..)?.find('/')?;
    let inside = url.strip_suffix('/').unwrap_or(url);
    let slash = inside.get(path..)?.rfind('/')?;
    Some(path + slash + 1)
}
