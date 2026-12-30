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

/// The most requests that [`Client::storage_of`] sends for one URL. A walk that
/// needs more ends in [`ReadError::WalkLimit`].
pub const MAX_WALK_REQUESTS: usize = 32;

/// Reads pods through the HTTP exchange of the host. Each request is a `GET`, to
/// which the client adds no credentials.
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
    /// The walk starts at the URL that answered. If the host followed a redirect of the
    /// resource, that URL and the storage can be on another origin than `url`.
    ///
    /// The result is `None` if every container answered and none is a storage.
    ///
    /// # Errors
    /// If no storage was found, the first resource on the way that may be the storage
    /// gives the error: [`ReadError::Status`] if it refused to answer, and
    /// [`ReadError::LinkField`] if a line of its field `Link` is malformed. Any other
    /// [`ReadError`] if the host gave no outcome, and [`ReadError::WalkLimit`] if
    /// the walk would send more than [`MAX_WALK_REQUESTS`] requests.
    pub fn storage_of(&self, url: &str) -> Result<Option<String>, ReadError> {
        let first = self.send(&http_url(url)?, ANY)?;
        let start = without_query(first.iri());
        let mut unknown = None;
        let mut resource = first;
        let mut path = start.clone();
        let mut requests = 1;
        loop {
            let here = without_query(resource.iri());
            // A redirect can lead to a storage that does not hold the resource.
            if resource.is_storage() && here.ends_with('/') && start.starts_with(&here) {
                return Ok(Some(here));
            }
            let link_fault = resource
                .link_faults()
                .first()
                .map(|error| ReadError::LinkField {
                    url: without_password(resource.url()),
                    error: *error,
                });
            if let Some(error) = success(resource).err().or(link_fault) {
                unknown.get_or_insert(error);
            }
            let Some(parent) = parent(&path) else {
                return unknown.map_or(Ok(None), Err);
            };
            if requests == MAX_WALK_REQUESTS {
                return Err(ReadError::WalkLimit {
                    url: without_password(&start),
                    limit: MAX_WALK_REQUESTS,
                });
            }
            requests += 1;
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
            return Err(ReadError::NotContainer {
                url: without_password(&url),
            });
        }
        Ok(Container::read(&*resource.dataset()?, resource.url()))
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
                url: without_password(target),
            }),
            Err(failure) => Err(ReadError::Exchange {
                url: without_password(target),
                failure,
            }),
        }
    }
}

fn success(resource: Resource) -> Result<Resource, ReadError> {
    if resource.status().is_success() {
        return Ok(resource);
    }
    Err(ReadError::Status(Box::new(resource)))
}

fn http_url(url: &str) -> Result<Iri, ReadError> {
    let not_http = || ReadError::Url {
        url: without_password(url),
    };
    let text = canonical(url).ok_or_else(not_http)?;
    // The canonical text is built from a parsed URL, so the parser refuses it
    // only when the input was refused already.
    parse_uri(&text).ok().ok_or_else(not_http)
}

/// The spelling of an HTTP URL that the client sends and compares: a lower-case
/// scheme and host, no default port, escaped dots read as dots, dot segments
/// removed, a root path for an origin, and no fragment. `None` if the text is
/// not an absolute URL of HTTP or HTTPS.
pub(crate) fn canonical(url: &str) -> Option<String> {
    let iri = parse_uri(url).ok()?;
    let scheme = iri.scheme()?.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = iri.authority()?;
    // Only the host is case-insensitive; the userinfo is kept as written.
    let (userinfo, host) = match authority.rsplit_once('@') {
        Some((user, host)) => (format!("{user}@"), host),
        None => (String::new(), authority),
    };
    let host = host.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let host = host.strip_suffix(default_port).unwrap_or(&host);
    if host.is_empty() {
        return None;
    }
    let path = iri.path().replace("%2e", ".").replace("%2E", ".");
    let query = iri
        .query()
        .map_or_else(String::new, |query| format!("?{query}"));
    Some(format!(
        "{scheme}://{userinfo}{host}{}{query}",
        remove_dot_segments(&path)
    ))
}

/// Remove the dot segments of a path, as RFC 3986 section 5.2.4 does.
fn remove_dot_segments(path: &str) -> String {
    let segments: Vec<&str> = path.split('/').collect();
    let last = segments.len() - 1;
    let mut kept: Vec<&str> = Vec::new();
    for (index, segment) in segments.iter().enumerate().skip(1) {
        match *segment {
            "." => {
                if index == last {
                    kept.push("");
                }
            }
            ".." => {
                kept.pop();
                if index == last {
                    kept.push("");
                }
            }
            other => kept.push(other),
        }
    }
    format!("/{}", kept.join("/"))
}

/// The URL for an error text: the password of its userinfo is replaced by `***`. The text
/// can be one that is no valid URL.
pub(crate) fn without_password(url: &str) -> String {
    let hidden = url.split_once("//").and_then(|(scheme, rest)| {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let (userinfo, host) = authority.rsplit_once('@')?;
        let (user, _) = userinfo.split_once(':')?;
        Some(format!("{scheme}//{user}:***@{host}{path}"))
    });
    hidden.unwrap_or_else(|| url.to_owned())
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
