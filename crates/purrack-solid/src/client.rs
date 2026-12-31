// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::time::Duration;

use purrack_acl::Dialect;
use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::{AclDocument, DiscoveryError, Effective};
use purrack_exchange::{Clock, Fetch, FetchError, Fetching, Verb};
use purrdf_iri::{Iri, parse_uri};

use crate::acl::{AccessControl, AccessDocument, AccessTarget};
use crate::container::Container;
use crate::error::ReadError;
use crate::profile::Profile;
use crate::resource::Resource;
use crate::type_index::TypeIndex;

const RDF: &str = "text/turtle, application/ld+json";
const TURTLE: &str = "text/turtle";
const ANY: &str = "*/*";
const NOT_FOUND: u16 = 404;

/// The time that one request may take, unless the caller sets another.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The time that one call may take in all, across its requests, unless the caller sets
/// another.
const DEFAULT_DEADLINE: Duration = Duration::from_secs(60);

/// The most bytes of an answer that holds a few fields: the metadata of a login provider,
/// a token, a channel, or the answer of an inbox. A request that needs only the status and
/// the header fields of a resource has this limit too.
// Provider metadata is a few KiB, and an ID token with many claims stays below 16 KiB.
pub const MAX_SMALL_BODY: usize = 64 * 1024;

/// The most bytes of a document that the client parses: a profile, a listing, a type index,
/// an access control document or a notification description.
// A listing is the longest of them. At about 300 bytes for each member with its metadata,
// this holds more than 10,000 members. A parsed graph takes more memory than its text.
pub const MAX_DOCUMENT_BODY: usize = 4 * 1024 * 1024;

/// The most bytes of a resource that [`Client::get`] reads, unless the caller sets another
/// limit with [`Client::with_max_body`].
// A photo or a long text fits, and a host with little memory can still hold it.
pub const DEFAULT_MAX_BODY: usize = 16 * 1024 * 1024;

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

/// Reads and writes pods through the HTTP client of the host. Each read is a `GET`. A write is
/// a request of [`purrack_write`] that the caller gives to [`Client::write`], or the `PUT` of
/// [`Client::write_access`]. The other requests are a `POST` of a subscription, of a delivery to an inbox or for a token.
///
/// Each request has a time limit and a body limit, which the host enforces as [`Fetch`]
/// states. Where the body is needed, a success over its limit is a [`ReadError::Exchange`]
/// with [`FetchError::TooLarge`]. Where only the status and the `Link` field are needed, such
/// a success is taken with its header fields, and its body is not read. That holds for each
/// request of [`Client::storage_of`], and for the request for the resource itself in
/// [`Client::access_control`], [`Client::access_target`], [`Client::wac_effective`] and
/// [`Client::notification_descriptions`], and for [`Client::write`] and
/// [`Client::write_access`]. An answer over the limit that is not a success is read by its
/// status and header fields, and its body is then empty. A call that can send several requests
/// also has one deadline for all of them, see [`Client::with_deadline`].
///
/// The client adds no credentials. Over a [`Session`](crate::Session), its requests have them.
#[derive(Clone, Debug)]
pub struct Client<F, C> {
    fetch: F,
    clock: C,
    timeout: Duration,
    deadline: Duration,
    max_body: usize,
}

/// The instant after which a call sends no request, in microseconds since the Unix epoch.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budget {
    until: u64,
}

/// What one request may take, and whether its body is needed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    timeout: Duration,
    max_body: usize,
    head_only: bool,
}

impl<F: Fetch, C: Clock> Client<F, C> {
    /// A client whose requests go through `fetch`, and which measures its deadlines by
    /// `clock`. A request has a time limit of 30 seconds, a call that can send several has 60
    /// seconds in all, and [`Client::get`] reads at most [`DEFAULT_MAX_BODY`].
    pub const fn new(fetch: F, clock: C) -> Self {
        Self {
            fetch,
            clock,
            timeout: DEFAULT_TIMEOUT,
            deadline: DEFAULT_DEADLINE,
            max_body: DEFAULT_MAX_BODY,
        }
    }

    /// Set the time limit of each request, which the host enforces.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the time that one call may take in all, if it can send several requests:
    /// [`Client::storage_of`], [`Client::access_control`], [`Client::access_target`],
    /// [`Client::wac_effective`], [`Client::notification_descriptions`] and
    /// [`Client::tokens`].
    ///
    /// A request of such a call gets no more time than the call has left, and after the
    /// deadline no request is sent and the call fails with [`FetchError::Timeout`]. An answer
    /// that arrives after the deadline is still used. The deadline is a time of the host's
    /// clock, so a clock that runs back moves it. The other methods send one request, have
    /// its time limit alone and do not read the clock.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Set the most bytes of a resource that [`Client::get`] reads, which the host enforces.
    /// The other requests keep [`MAX_DOCUMENT_BODY`] or [`MAX_SMALL_BODY`].
    #[must_use]
    pub const fn with_max_body(mut self, max_body: usize) -> Self {
        self.max_body = max_body;
        self
    }

    /// Get a resource of any media type, of at most the size that
    /// [`Client::with_max_body`] sets.
    ///
    /// # Errors
    /// [`ReadError`] if the URL is not one of HTTP, no response came, the status is not a
    /// success, or the resource is over the limit.
    pub fn get(&self, url: &str) -> Result<Resource, ReadError> {
        success(self.send(&http_url(url)?, ANY, self.one(self.max_body))?)
    }

    /// Get a resource and ask for Turtle or JSON-LD, of at most [`MAX_DOCUMENT_BODY`] bytes.
    /// The server can answer with another media type, and [`Resource::dataset`] parses the body.
    ///
    /// # Errors
    /// [`ReadError`] as for [`Client::get`].
    pub fn get_rdf(&self, url: &str) -> Result<Resource, ReadError> {
        success(self.send(&http_url(url)?, RDF, self.one(MAX_DOCUMENT_BODY))?)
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
    /// The walk starts at the URL that the host reports as the one that answered. It needs no
    /// body, so the length of a resource does not matter. The walk has one deadline, see
    /// [`Client::with_deadline`].
    ///
    /// The result is `None` if every container answered and none is a storage.
    ///
    /// # Errors
    /// If no storage was found, the first resource on the way that may be the storage
    /// gives the error: [`ReadError::Status`] if it refused to answer, and
    /// [`ReadError::LinkField`] if a line of its field `Link` is malformed. Any other
    /// [`ReadError`] if the host gave no response or no time, and [`ReadError::WalkLimit`] if the walk would send more
    /// than [`MAX_WALK_REQUESTS`] requests.
    pub fn storage_of(&self, url: &str) -> Result<Option<String>, ReadError> {
        let url = http_url(url)?;
        let budget = self.budget()?;
        let first = self.head(&url, budget)?;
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
            resource = self.head(&http_url(&path)?, budget)?;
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
    /// The body of the resource is not needed, so its length does not matter. The document is
    /// at most [`MAX_DOCUMENT_BODY`] bytes. Both requests share one deadline, see
    /// [`Client::with_deadline`].
    ///
    /// # Errors
    /// [`ReadError::Exchange`] if no response came or the document is over its limit,
    /// [`ReadError::Clock`] if the host tells no time,
    /// [`ReadError::Status`] if the resource or its document answers with neither a success
    /// nor a 404, [`ReadError::LinkField`] if a line of `Link` is malformed and names no
    /// document, or hides the type of the document,
    /// [`ReadError::AccessLinks`] if the resource names more than one document,
    /// [`ReadError::AccessMedia`] if the document is not Turtle, and [`ReadError::Access`]
    /// if it does not parse in its language.
    pub fn access_control(&self, url: &str) -> Result<Option<AccessControl>, ReadError> {
        let url = http_url(url)?;
        let target = self.access_target_within(&url, self.budget()?)?;
        Ok(target.and_then(AccessTarget::into_control))
    }

    /// Find the access control document of a resource, to write it with
    /// [`Client::write_access`]. The requests are those of [`Client::access_control`] for the
    /// URL without its query, since a server states that a resource is the root of a storage
    /// only for the URL of the storage itself. The client assumes that the document of a path
    /// controls every query on it, for which WAC states no rule. If a server gives a query its
    /// own document, this finds the document of the path. [`AccessTarget::resource`] names the
    /// resource that a write changes.
    ///
    /// The result is `None` if the resource answers 404 or names no document, since no
    /// document can then be written. If the document that it names answers 404, the result
    /// gives its URL, and [`AccessTarget::control`] is `None`.
    ///
    /// # Errors
    /// [`ReadError`] as for [`Client::access_control`].
    pub fn access_target(&self, url: &str) -> Result<Option<AccessTarget>, ReadError> {
        let url = http_url(&without_query(&http_url(url)?))?;
        self.access_target_within(&url, self.budget()?)
    }

    fn access_target_within(
        &self,
        url: &Iri,
        budget: Budget,
    ) -> Result<Option<AccessTarget>, ReadError> {
        let resource = self.head(url, budget)?;
        if resource.status() == NOT_FOUND {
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
        let target = http_url(&target)?;
        let limits = self.within(budget, &target, MAX_DOCUMENT_BODY)?;
        let response = self.send(&target, TURTLE, limits)?;
        if response.status() == NOT_FOUND {
            return Ok(Some(AccessTarget::new(&resource, &response, None)));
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
        let control = AccessControl::new(base.to_owned(), document);
        Ok(Some(AccessTarget::new(&resource, &response, Some(control))))
    }

    /// Find the WAC document that controls a resource: its own, or else the nearest one of
    /// the containers from its parent up to and including `root`, the root container of the
    /// storage. The walk is the one of [`Effective::discover`], with each step read by
    /// [`Client::access_control`].
    ///
    /// Both URLs are taken in the spelling that the client sends, so the source that the
    /// walk reports matches the rules of the document. The source is the URL asked for at
    /// each step, not another URL that the host reports as the one that answered.
    ///
    /// The whole walk has one deadline, see [`Client::with_deadline`].
    ///
    /// The caller evaluates a request with [`Effective::evaluate`], which uses no network. A
    /// document in another language stops the walk with an error. Skipping it would pass over
    /// the rules of another access model.
    ///
    /// # Errors
    /// [`DiscoveryError::Fetch`] with a [`ReadError`] if either URL is not an HTTP URL that
    /// the client accepts, if the host tells no time, or if a step fails, including [`ReadError::NotWac`] for a document
    /// in Access Control Policy. [`DiscoveryError::OutsideRoot`] and
    /// [`DiscoveryError::NoRootDocument`] as for [`Effective::discover`].
    pub fn wac_effective(
        &self,
        url: &str,
        root: &str,
    ) -> Result<Effective, DiscoveryError<ReadError>> {
        let url = http_url(url).map_err(DiscoveryError::Fetch)?;
        let root = http_url(root).map_err(DiscoveryError::Fetch)?;
        let budget = self.budget().map_err(DiscoveryError::Fetch)?;
        Effective::discover(url.as_str(), root.as_str(), |candidate| {
            let candidate = http_url(candidate)?;
            let target = self.access_target_within(&candidate, budget)?;
            let Some(control) = target.and_then(AccessTarget::into_control) else {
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
    fn send(&self, url: &Iri, accept: &str, limits: Limits) -> Result<Resource, ReadError> {
        self.exchange_with(Verb::Get, url, &[("accept", accept)], &[], limits)
    }

    /// Get the status and the header fields for `url`, whatever its status is. If the
    /// response is over [`MAX_SMALL_BODY`], the body was not read and is empty, also for a
    /// success. So a caller must not use the body.
    pub(crate) fn head(&self, url: &Iri, budget: Budget) -> Result<Resource, ReadError> {
        let limits = Limits {
            head_only: true,
            ..self.within(budget, url, MAX_SMALL_BODY)?
        };
        self.send(url, ANY, limits)
    }

    /// The deadline of a call that starts now.
    pub(crate) fn budget(&self) -> Result<Budget, ReadError> {
        let now = self.clock.now().map_err(ReadError::Clock)?;
        let deadline = u64::try_from(self.deadline.as_micros()).unwrap_or(u64::MAX);
        Ok(Budget {
            until: now.micros().saturating_add(deadline),
        })
    }

    /// The limits of the only request of a call.
    pub(crate) const fn one(&self, max_body: usize) -> Limits {
        Limits {
            timeout: self.timeout,
            max_body,
            head_only: false,
        }
    }

    /// The limits of the only request of a call that needs no body of its answer.
    pub(crate) const fn one_head(&self) -> Limits {
        Limits {
            timeout: self.timeout,
            max_body: MAX_SMALL_BODY,
            head_only: true,
        }
    }

    /// The limits of a request to `url` within `budget`: its time is the time limit of a
    /// request, or the time left in the call if that is less.
    pub(crate) fn within(
        &self,
        budget: Budget,
        url: &Iri,
        max_body: usize,
    ) -> Result<Limits, ReadError> {
        let now = self.clock.now().map_err(ReadError::Clock)?.micros();
        let left = budget.until.saturating_sub(now);
        if left == 0 {
            return Err(ReadError::Exchange {
                url: without_fragment(url).to_owned(),
                failure: FetchError::Timeout,
            });
        }
        Ok(Limits {
            timeout: self.timeout.min(Duration::from_micros(left)),
            max_body,
            head_only: false,
        })
    }

    /// Send a request with its method, its header fields and its body, and get the response,
    /// whatever its status is. An answer over its limit is given with an empty body if it is
    /// not a success, or if `limits` says that the body is not needed.
    pub(crate) fn exchange_with(
        &self,
        verb: Verb,
        url: &Iri,
        headers: &[(&'static str, &str)],
        body: &[u8],
        limits: Limits,
    ) -> Result<Resource, ReadError> {
        let target = without_fragment(url);
        let request = Fetching {
            verb,
            url: target,
            headers,
            body,
            timeout: limits.timeout,
            max_body: limits.max_body,
        };
        let response = match self.fetch.fetch(request) {
            Ok(response) => response,
            Err(FetchError::TooLarge { response, .. })
                if limits.head_only || !is_success(response.status) =>
            {
                *response
            }
            Err(mut failure) => {
                // The error is shown with `Debug`, and a header field or a body can hold a
                // secret. A host leaves the body empty, and this does not depend on it.
                if let FetchError::TooLarge { response, .. } = &mut failure {
                    response.headers.clear();
                    response.body.clear();
                }
                return Err(ReadError::Exchange {
                    url: target.to_owned(),
                    failure,
                });
            }
        };
        let answered = http_url(response.final_url.as_deref().unwrap_or(target))?;
        let answered = http_url(without_fragment(&answered))?;
        Ok(Resource::new(answered, response))
    }
}

pub(crate) fn is_success(status: u16) -> bool {
    (200..=299).contains(&status)
}

pub(crate) fn success(resource: Resource) -> Result<Resource, ReadError> {
    if is_success(resource.status()) {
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
#[must_use]
pub fn canonical(url: &str) -> Option<String> {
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
pub(crate) fn without_query(url: &Iri) -> String {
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
