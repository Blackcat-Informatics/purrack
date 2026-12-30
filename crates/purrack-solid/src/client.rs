// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::time::Duration;

use purrack_acl::Dialect;
use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::{AclDocument, DiscoveryError, Effective};
use purrdf_iri::{Iri, parse_uri};
use purrdf_sparql_eval::remote_http::DEFAULT_TIMEOUT;
use purrdf_sparql_eval::{HttpExchange, HttpExchangeRequest, HttpMethod, HttpOutcome};

use crate::acl::{AccessControl, AccessDocument};
use crate::container::Container;
use crate::error::ReadError;
use crate::profile::Profile;
use crate::resource::Resource;
use crate::type_index::TypeIndex;

const RDF: &str = "text/turtle, application/ld+json";
const TURTLE: &str = "text/turtle";
const ANY: &str = "*/*";
const NOT_FOUND: u16 = 404;

/// Whether a field `Content-Type` names Turtle, whatever its parameters are.
fn is_turtle(media_type: &str) -> bool {
    media_type
        .split(';')
        .next()
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(TURTLE))
}

/// The most requests that [`Client::storage_of`] sends for one URL. A walk that
/// needs more ends in [`ReadError::WalkLimit`].
pub const MAX_WALK_REQUESTS: usize = 32;

/// Reads pods through the HTTP exchange of the host. Each read is a `GET`, and the only
/// other request is a `POST` of a subscription, of a delivery to an inbox or for a token.
/// The client adds no credentials. Over a [`Session`](crate::Session), its requests have them.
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
                    url: resource.url().to_owned(),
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
                    url: start,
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
            return Err(ReadError::NotContainer { url });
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

    /// Read the access control document of a resource, which its `acl` link names.
    ///
    /// The result is `None` if the resource answers 404, if it names no document, or if
    /// its document answers 404. A resource that inherits its rules has no document of its
    /// own, so the walk up for them, [`purrack_acl::wac::Effective::discover`], continues
    /// on `None`.
    ///
    /// The document is read as Turtle, and its language is the one that its response
    /// states with a `Link` of `rel="type"`. A malformed line of its `Link` field is an
    /// error when the document would otherwise be read as WAC.
    ///
    /// # Errors
    /// [`ReadError::Status`] if the resource or its document answers with neither a success
    /// nor a 404, [`ReadError::LinkField`] if a line of `Link` is malformed and names no
    /// document, or hides the type of the document,
    /// [`ReadError::AccessLinks`] if the resource names more than one document,
    /// [`ReadError::AccessMedia`] if the document is not Turtle, and [`ReadError::Access`]
    /// if it does not parse in its language.
    pub fn access_control(&self, url: &str) -> Result<Option<AccessControl>, ReadError> {
        let resource = self.send(&http_url(url)?, ANY)?;
        if resource.status().code() == NOT_FOUND {
            return Ok(None);
        }
        let resource = success(resource)?;
        // The same link written twice names one document.
        let mut targets = resource.related("acl")?;
        targets.sort();
        targets.dedup();
        if targets.len() > 1 {
            return Err(ReadError::AccessLinks {
                url: resource.url().to_owned(),
                count: targets.len(),
            });
        }
        let Some(target) = targets.pop() else {
            return match resource.link_faults().first() {
                Some(error) => Err(ReadError::LinkField {
                    url: resource.url().to_owned(),
                    error: *error,
                }),
                None => Ok(None),
            };
        };
        // A resource that inherits its rules has no document of its own, so the server
        // answers 404 for it, and the walk up must go on.
        let response = self.send(&http_url(&target)?, TURTLE)?;
        if response.status().code() == NOT_FOUND {
            return Ok(None);
        }
        let response = success(response)?;
        if !response.media_type().is_some_and(is_turtle) {
            return Err(ReadError::AccessMedia {
                url: response.url().to_owned(),
                media_type: response.media_type().map(str::to_owned),
            });
        }
        let types = response.related("type")?;
        let base = response.url();
        let dialect = Dialect::detect(types.iter().map(String::as_str));
        // WAC states no type, so a malformed line can hide the type of an ACP document.
        // Such a document is not read as WAC.
        if let (Dialect::Wac, Some(error)) = (dialect, response.link_faults().first()) {
            return Err(ReadError::LinkField {
                url: base.to_owned(),
                error: *error,
            });
        }
        let parsed = match dialect {
            Dialect::Wac => {
                AclDocument::from_turtle(response.body(), base).map(AccessDocument::Wac)
            }
            Dialect::Acp => {
                AcrDocument::from_turtle(response.body(), base).map(AccessDocument::Acp)
            }
        };
        let document = parsed.map_err(|error| ReadError::Access {
            url: base.to_owned(),
            error: Box::new(error),
        })?;
        Ok(Some(AccessControl::new(base.to_owned(), document)))
    }

    /// Find the WAC document that controls a resource: its own, or else the nearest one of
    /// the containers from its parent up to and including `root`, the root container of the
    /// storage. The walk is the one of [`Effective::discover`], with each step read by
    /// [`Client::access_control`].
    ///
    /// Both URLs are taken in the spelling that the client sends, so the source that the
    /// walk reports matches the rules of the document. The source is the URL asked for at
    /// each step, not the URL that answered after a redirect.
    ///
    /// The caller evaluates a request with [`Effective::evaluate`], which uses no network. A
    /// document in another language stops the walk with an error. Skipping it would pass over
    /// the rules of another access model.
    ///
    /// # Errors
    /// [`DiscoveryError::Fetch`] with a [`ReadError`] if either URL is not an HTTP URL that
    /// the client accepts, or if a step fails, including [`ReadError::NotWac`] for a document
    /// in Access Control Policy. [`DiscoveryError::OutsideRoot`] and
    /// [`DiscoveryError::NoRootDocument`] as for [`Effective::discover`].
    pub fn wac_effective(
        &self,
        url: &str,
        root: &str,
    ) -> Result<Effective, DiscoveryError<ReadError>> {
        let url = http_url(url).map_err(DiscoveryError::Fetch)?;
        let root = http_url(root).map_err(DiscoveryError::Fetch)?;
        Effective::discover(url.as_str(), root.as_str(), |candidate| {
            let Some(control) = self.access_control(candidate)? else {
                return Ok(None);
            };
            match control.document() {
                AccessDocument::Wac(document) => Ok(Some(document.clone())),
                AccessDocument::Acp(_) => Err(ReadError::NotWac {
                    url: control.url().to_owned(),
                }),
            }
        })
    }

    /// Get the response for `url`, whatever its status is.
    fn send(&self, url: &Iri, accept: &str) -> Result<Resource, ReadError> {
        self.exchange_with(HttpMethod::Get, url, &[("accept", accept)], &[])
    }

    /// Send a request with its method, its header fields and its body, and get the response,
    /// whatever its status is.
    pub(crate) fn exchange_with(
        &self,
        method: HttpMethod,
        url: &Iri,
        headers: &[(&'static str, &str)],
        body: &[u8],
    ) -> Result<Resource, ReadError> {
        let target = without_fragment(url);
        let request = HttpExchangeRequest {
            method,
            target,
            fixed_headers: headers,
            profile_headers: &[],
            body,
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

pub(crate) fn success(resource: Resource) -> Result<Resource, ReadError> {
    if resource.status().is_success() {
        return Ok(resource);
    }
    Err(ReadError::Status(Box::new(resource)))
}

pub(crate) fn http_url(url: &str) -> Result<Iri, ReadError> {
    let not_http = || ReadError::Url {
        url: without_userinfo(url),
    };
    let text = canonical(url).ok_or_else(not_http)?;
    // The canonical text is built from a parsed URL, so the parser refuses it
    // only when the input was refused already.
    parse_uri(&text).ok().ok_or_else(not_http)
}

/// The spelling of an HTTP URL that the client sends and compares: a lower-case
/// scheme and host, no default port, escaped dots read as dots, dot segments
/// removed, a root path for an origin, and no fragment. `None` if the text is
/// not an absolute URL of HTTP or HTTPS, or has userinfo.
pub(crate) fn canonical(url: &str) -> Option<String> {
    let iri = parse_uri(url).ok()?;
    let scheme = iri.scheme()?.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = iri.authority()?;
    // RFC 9110 section 4.2.4 forbids a sender to write userinfo in an HTTP URL.
    if authority.contains('@') {
        return None;
    }
    let host = authority.to_ascii_lowercase();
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
        "{scheme}://{host}{}{query}",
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

/// `text` for an error, with `***` in place of what can be userinfo. The text can be one that
/// is no valid URL, so everything from the first colon to the last `@` is hidden.
pub(crate) fn without_userinfo(text: &str) -> String {
    let hidden = text.rsplit_once('@').map(|(before, after)| {
        let kept = before.split_once(':').map_or("", |(first, _)| first);
        format!("{kept}:***@{after}")
    });
    hidden.unwrap_or_else(|| text.to_owned())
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
