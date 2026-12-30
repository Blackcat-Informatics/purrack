// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The lookups, one request after another.

use core::time::Duration;

use purrack_atproto::{Did, Handle};
use purrack_exchange::TxtLookup;
use purrack_identity::{
    Account, Answer, Confirmation, Discovery, DocumentError, Endpoint, History, Identity, Lookup,
    Method, MethodError, Network, PlcError, PlcProblem, VerifySignature,
};
use purrdf_iri::{Iri, parse_uri};
use purrdf_lex::json::{self, Value};
use purrdf_sparql_eval::remote_http::DEFAULT_TIMEOUT;
use purrdf_sparql_eval::{
    HttpExchange, HttpExchangeRequest, HttpFailure, HttpMethod, HttpOutcome, HttpResponse,
};

use crate::error::{HandleError, PublishError, ResolveError};

/// The most redirects that a lookup of a handle over HTTPS follows. After one more, the
/// lookup has no answer.
pub const MAX_REDIRECTS: usize = 5;

/// Looks up accounts through the HTTP exchange `E` and the TXT lookup `T` of the host.
#[derive(Clone, Debug)]
pub struct Resolver<E, T> {
    exchange: E,
    txt: T,
    network: Network,
    directory: Endpoint,
    timeout: Duration,
}

impl<E: HttpExchange, T: TxtLookup> Resolver<E, T> {
    /// A resolver for the names that `network` admits. The server `directory` holds the
    /// documents of `did:plc`, and the caller vouches for it. Each request has the time limit that the exchange defines.
    pub const fn new(exchange: E, txt: T, network: Network, directory: Endpoint) -> Self {
        Self {
            exchange,
            txt,
            network,
            directory,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Set the time limit of each request, which the host enforces.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Read the document of `did`.
    ///
    /// The document decides who writes for the account, so it must come from the address
    /// that the DID gives. A redirect is an error.
    ///
    /// # Errors
    /// [`ResolveError`] if the DID has no such address, if no document came from it, or if
    /// the document is about another DID.
    pub fn identity(&self, did: &Did) -> Result<Identity, ResolveError> {
        let text = self.document_text(did)?;
        Identity::from_document(did, &text, self.network).map_err(ResolveError::Document)
    }

    /// Read the document of `did`, and also give it as it came.
    ///
    /// # Errors
    /// As for [`identity`](Self::identity).
    pub(crate) fn document(&self, did: &Did) -> Result<(Identity, Value), ResolveError> {
        let text = self.document_text(did)?;
        let identity = Identity::from_document(did, &text, self.network);
        let identity = identity.map_err(ResolveError::Document)?;
        let document = json::read(&text);
        let document = document.map_err(|_error| ResolveError::Document(DocumentError::Json))?;
        Ok((identity, document))
    }

    fn document_text(&self, did: &Did) -> Result<String, ResolveError> {
        let method = Method::of(did, self.network).map_err(ResolveError::Method)?;
        let url = method.document_url(did, &self.directory);
        let body = self.read(&url, "application/did+ld+json, application/json")?;
        String::from_utf8(body).map_err(|_error| ResolveError::Document(DocumentError::Json))
    }

    /// Read and verify every operation of a `did:plc`, also the undone ones. This is the
    /// evidence of who held the account at an earlier time.
    ///
    /// The directory can leave out operations, and [`History::replay`] says which ones.
    ///
    /// # Errors
    /// [`ResolveError`] as for [`identity`](Self::identity), also for a DID of another method,
    /// and [`ResolveError::Log`] if the log does not hold.
    pub fn history(&self, did: &Did, verify: VerifySignature<'_>) -> Result<History, ResolveError> {
        let method = Method::of(did, self.network).map_err(ResolveError::Method)?;
        if method != Method::Plc {
            return Err(ResolveError::Method(MethodError::Unsupported));
        }
        let url = History::audit_log_url(did, &self.directory);
        let log = String::from_utf8(self.read(&url, "application/json")?);
        let problem = PlcProblem::NotALog;
        let log = log.map_err(|_error| ResolveError::Log(PlcError { entry: 0, problem }))?;
        History::replay(did, &log, self.network, verify).map_err(ResolveError::Log)
    }

    /// Send the last operation of `next` to the directory.
    ///
    /// `next` is the history of the DID with that operation [appended](History::append), so
    /// its signature and the rules of the method are checked already. The directory takes the
    /// operation only if the one that it replaces is still in force there. A stale history
    /// thus undoes nothing.
    ///
    /// # Errors
    /// [`PublishError`] if the directory refuses, or if its answer is not known.
    pub fn publish(&self, next: &History) -> Result<(), PublishError> {
        let Some((operation, before)) = next.operations().split_last() else {
            return Ok(());
        };
        let index = Some(before.len());
        let replaced = before
            .iter()
            .rfind(|earlier| earlier.undone_by.is_none() || earlier.undone_by == index)
            // An entity tag stands in quotes, and the directory compares them too.
            .map(|earlier| format!("\"{}\"", earlier.cid));
        let mut headers = vec![("content-type", "application/json")];
        if let Some(tag) = &replaced {
            headers.push(("if-match", tag));
        }
        let url = Method::Plc.document_url(next.did(), &self.directory);
        let body = operation.signed.to_json();
        let sent = self.send(HttpMethod::Post, &url, &headers, body.as_bytes());
        let unknown = |error| Err(PublishError::Unknown(error));
        match sent {
            // Another address answered, so nobody knows what the directory got.
            Ok(HttpOutcome::Response(response))
                if response.final_url.as_ref().is_some_and(|last| *last != url) =>
            {
                unknown(ResolveError::Redirected)
            }
            Ok(HttpOutcome::Response(response)) => match response.status.code() {
                200..=299 => Ok(()),
                status @ 400..=499 => Err(PublishError::Refused(status)),
                status => unknown(ResolveError::Status(status)),
            },
            Ok(HttpOutcome::OpaqueRedirect) => unknown(ResolveError::Redirected),
            Ok(_) => unknown(ResolveError::NoResponse),
            Err(failure) => unknown(ResolveError::Exchange(failure)),
        }
    }

    /// The body at `url`, from that address alone.
    fn read(&self, url: &str, accept: &str) -> Result<Vec<u8>, ResolveError> {
        let response = match self.get(url, accept) {
            Ok(HttpOutcome::Response(response)) => response,
            Ok(HttpOutcome::OpaqueRedirect) => return Err(ResolveError::Redirected),
            Ok(_) => return Err(ResolveError::NoResponse),
            Err(failure) => return Err(ResolveError::Exchange(failure)),
        };
        if response.final_url.as_ref().is_some_and(|last| *last != url) {
            return Err(ResolveError::Redirected);
        }
        match response.status.code() {
            200..=299 => Ok(response.body),
            _ if response.status.is_redirect() => Err(ResolveError::Redirected),
            404 => Err(ResolveError::NotFound),
            410 => Err(ResolveError::Gone),
            status => Err(ResolveError::Status(status)),
        }
    }

    pub(crate) const fn network(&self) -> Network {
        self.network
    }

    /// Ask DNS and HTTPS which DID `handle` names. Both are asked, so the result also shows
    /// whether they contradict each other.
    ///
    /// `None` if the network does not admit the handle. No request is sent for it.
    #[must_use]
    pub fn discover(&self, handle: &Handle) -> Option<Discovery> {
        let lookup = Lookup::new(handle, self.network)?;
        let dns = match lookup.dns_name() {
            Some(name) => self
                .txt
                .txt(&name, self.timeout)
                .map_or(Answer::Unavailable, |records| {
                    Answer::from_txt(records.iter().map(String::as_str))
                }),
            // DNS cannot hold such a name, so it names no DID.
            None => Answer::Absent,
        };
        Some(Discovery {
            handle: handle.normalized(),
            dns,
            https: self.well_known(lookup.well_known_url()),
        })
    }

    /// Look up the handle that `identity` claims, and compare the two.
    #[must_use]
    pub fn confirm(&self, identity: &Identity) -> Confirmation {
        let Some(handle) = identity.claimed_handle() else {
            return Confirmation::Unclaimed;
        };
        self.discover(handle)
            .map_or(Confirmation::Reserved, |discovery| {
                identity.confirm(&discovery, self.network)
            })
    }

    /// Find the account that `handle` names and whose document claims that handle.
    ///
    /// # Errors
    /// [`HandleError`] if the handle names no one account, or if the account does not name
    /// it back.
    pub fn account_of(&self, handle: &Handle) -> Result<Identity, HandleError> {
        let discovery = self.discover(handle).ok_or(HandleError::Reserved)?;
        let did = match discovery.answer() {
            Answer::Did(did) => did.clone(),
            Answer::Absent => return Err(HandleError::Absent),
            Answer::Ambiguous => return Err(HandleError::Ambiguous),
            Answer::Unavailable => return Err(HandleError::Unresolved),
        };
        match self.identity(&did) {
            Ok(identity) => match identity.confirm(&discovery, self.network) {
                Confirmation::Confirmed(_) => Ok(identity),
                _ => Err(HandleError::Unclaimed(did)),
            },
            Err(error) => Err(HandleError::Did(did, error)),
        }
    }

    /// Read the document of `account` again. `started` is the time now, in milliseconds
    /// since the Unix epoch, from the clock that the account uses. Return whether the
    /// document replaced the last one, as [`Account::refresh`] does.
    ///
    /// If the server says that the DID has no document, that [refutes](Account::refute) the
    /// last one, also if the clock went back, and no host may write for the account. After
    /// any other error the last document holds until its age ends the right to write. A
    /// document that is not taken because the clock went back also refutes the last one, if
    /// the two differ.
    ///
    /// # Errors
    /// The [`ResolveError`] of [`identity`](Self::identity).
    pub fn refresh(&self, account: &mut Account, started: i64) -> Result<bool, ResolveError> {
        match self.identity(account.identity().did()) {
            Ok(identity) => {
                let same = identity == *account.identity();
                let taken = account.refresh(identity, started);
                if !taken && !same {
                    account.refute(started);
                }
                Ok(taken)
            }
            Err(error) => {
                if error.is_absence() {
                    account.refute(started);
                }
                Err(error)
            }
        }
    }

    /// Ask the server of a handle, and follow its redirects to servers that the network
    /// admits.
    fn well_known(&self, mut url: String) -> Answer {
        for _ in 0..=MAX_REDIRECTS {
            let Ok(HttpOutcome::Response(response)) = self.get(&url, "text/plain") else {
                return Answer::Unavailable;
            };
            let answered = response.final_url.as_deref().unwrap_or(&url);
            let Some(answered) = self.admitted(answered) else {
                return Answer::Unavailable;
            };
            let status = response.status.code();
            if !response.status.is_redirect() {
                return Answer::from_well_known(status, &response.body);
            }
            let next = location(&response).and_then(|next| answered.resolve(next).ok());
            let Some(next) = next.and_then(|next| self.admitted(next.as_str())) else {
                return Answer::Unavailable;
            };
            let (document, _) = next.as_str().split_once('#').unwrap_or((next.as_str(), ""));
            document.clone_into(&mut url);
        }
        Answer::Unavailable
    }

    /// `url` if its server is one that the network admits. On the public network a handle
    /// resolves at the default port of HTTPS alone.
    fn admitted(&self, url: &str) -> Option<Iri> {
        let url = parse_uri(url).ok()?;
        let server = format!("{}://{}", url.scheme()?, url.authority()?);
        let server = Endpoint::parse(&server, self.network).ok()?;
        (self.network == Network::Development || server.port() == 443).then_some(url)
    }

    fn get(&self, target: &str, accept: &str) -> Result<HttpOutcome, HttpFailure> {
        self.send(HttpMethod::Get, target, &[("accept", accept)], &[])
    }

    fn send(
        &self,
        method: HttpMethod,
        target: &str,
        headers: &[(&'static str, &str)],
        body: &[u8],
    ) -> Result<HttpOutcome, HttpFailure> {
        self.exchange.exchange(HttpExchangeRequest {
            method,
            target,
            fixed_headers: headers,
            profile_headers: &[],
            body,
            timeout: self.timeout,
            stop: None,
        })
    }
}

/// The one `Location` of a redirect.
fn location(response: &HttpResponse) -> Option<&str> {
    let mut lines = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("location"));
    let (_, target) = lines.next()?;
    lines.next().is_none().then_some(target.as_str())
}
