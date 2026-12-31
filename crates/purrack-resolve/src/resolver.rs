// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The lookups, one request after another.

use core::time::Duration;

use purrack_atproto::{Did, Handle};
use purrack_exchange::{Clock, Fetch, FetchError, Fetched, Fetching, TxtLookup, Verb};
use purrack_identity::{
    Account, Answer, Confirmation, Discovery, DocumentError, Endpoint, History, Identity, Lookup,
    Method, MethodError, Network, PlcError, PlcProblem, VerifySignature,
};
use purrdf_iri::{Iri, parse_uri};
use purrdf_lex::json::{self, Value};

use crate::error::{HandleError, PublishError, ResolveError};

/// The most redirects that a lookup of a handle over HTTPS follows. After one more, the
/// lookup has no answer.
pub const MAX_REDIRECTS: usize = 5;

/// The time that one request may take, unless the caller sets another.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The time that one lookup may take in all, across its requests and its redirects.
const DEFAULT_LOOKUP: Duration = Duration::from_secs(60);

/// The most bytes of a response that holds a handle, a DID or the status of an error. A DID
/// is at most 2048 bytes, and a handle names no more than 253 bytes.
const SMALL_BODY: usize = 4 * 1024;

/// The most bytes of a DID document, which its reader accepts.
const DOCUMENT_BODY: usize = purrack_identity::MAX_DOCUMENT_BYTES;

/// Looks up accounts through the HTTP client `F`, the TXT lookup `T` and the clock `C` of the
/// host.
///
/// Each call of a public method has one deadline for all its requests, see
/// [`with_deadline`](Self::with_deadline).
#[derive(Clone, Debug)]
pub struct Resolver<F, T, C> {
    fetch: F,
    txt: T,
    clock: C,
    network: Network,
    directory: Endpoint,
    timeout: Duration,
    lookup: Duration,
}

/// The instant after which a call sends no request, in microseconds since the Unix epoch.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budget {
    until: u64,
}

impl<F: Fetch, T: TxtLookup, C: Clock> Resolver<F, T, C> {
    /// A resolver for the names that `network` admits. The server `directory` holds the
    /// documents of `did:plc`, and the caller vouches for it. The host gives `fetch` and
    /// `txt`, and it tells the time through `clock`.
    pub const fn new(fetch: F, txt: T, clock: C, network: Network, directory: Endpoint) -> Self {
        Self {
            fetch,
            txt,
            clock,
            network,
            directory,
            timeout: DEFAULT_TIMEOUT,
            lookup: DEFAULT_LOOKUP,
        }
    }

    /// Set the time limit of each request, which the host enforces.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the time that one call may take in all, across its requests. A request gets no more
    /// time than the call has left, and after the deadline no request is sent. An answer that
    /// arrives after the deadline is still used. The deadline is a time of the host's clock, so
    /// a clock that runs back moves it.
    #[must_use]
    pub const fn with_deadline(mut self, lookup: Duration) -> Self {
        self.lookup = lookup;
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
        let budget = self.budget()?;
        self.identity_within(did, budget)
    }

    pub(crate) fn identity_within(
        &self,
        did: &Did,
        budget: Budget,
    ) -> Result<Identity, ResolveError> {
        let text = self.document_text(did, budget)?;
        Identity::from_document(did, &text, self.network).map_err(ResolveError::Document)
    }

    /// Read the document of `did`, and also give it as it came.
    ///
    /// # Errors
    /// As for [`identity`](Self::identity).
    pub(crate) fn document(
        &self,
        did: &Did,
        budget: Budget,
    ) -> Result<(Identity, Value), ResolveError> {
        let text = self.document_text(did, budget)?;
        let identity = Identity::from_document(did, &text, self.network);
        let identity = identity.map_err(ResolveError::Document)?;
        let document = json::read(&text);
        let document = document.map_err(|_error| ResolveError::Document(DocumentError::Json))?;
        Ok((identity, document))
    }

    fn document_text(&self, did: &Did, budget: Budget) -> Result<String, ResolveError> {
        let method = Method::of(did, self.network).map_err(ResolveError::Method)?;
        let url = method.document_url(did, &self.directory);
        let accept = "application/did+ld+json, application/json";
        let body = self.read(&url, accept, DOCUMENT_BODY, budget)?;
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
        let budget = self.budget()?;
        self.history_within(did, verify, budget)
    }

    pub(crate) fn history_within(
        &self,
        did: &Did,
        verify: VerifySignature<'_>,
        budget: Budget,
    ) -> Result<History, ResolveError> {
        let method = Method::of(did, self.network).map_err(ResolveError::Method)?;
        if method != Method::Plc {
            return Err(ResolveError::Method(MethodError::Unsupported));
        }
        let url = History::audit_log_url(did, &self.directory);
        let log = String::from_utf8(self.read(
            &url,
            "application/json",
            purrack_identity::MAX_LOG_BYTES,
            budget,
        )?);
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
    /// [`PublishError::Refused`] if the directory refuses, [`PublishError::Unknown`] if its
    /// answer is not known, and [`PublishError::NotSent`] if no request could start in time.
    pub fn publish(&self, next: &History) -> Result<(), PublishError> {
        let budget = self.budget().map_err(PublishError::NotSent)?;
        self.publish_within(next, budget)
    }

    pub(crate) fn publish_within(
        &self,
        next: &History,
        budget: Budget,
    ) -> Result<(), PublishError> {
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
        // The time is fixed before the request, so a request that cannot start is not sent.
        let timeout = self.remaining(budget).map_err(PublishError::NotSent)?;
        let sent = self
            .dispatch(
                Verb::Post,
                &url,
                &headers,
                body.as_bytes(),
                SMALL_BODY,
                timeout,
            )
            .map_err(ResolveError::Fetch);
        let unknown = |error| Err(PublishError::Unknown(error));
        match sent {
            // Another address answered, so nobody knows what the directory got.
            Ok(response) if response.final_url.as_ref().is_some_and(|last| *last != url) => {
                unknown(ResolveError::Redirected)
            }
            Ok(response) => match response.status {
                200..=299 => Ok(()),
                status @ 400..=499 => Err(PublishError::Refused(status)),
                status if is_redirect(status) => unknown(ResolveError::Redirected),
                status => unknown(ResolveError::Status(status)),
            },
            Err(error) => unknown(error),
        }
    }

    /// Look up the handle that `identity` claims, and compare the two.
    #[must_use]
    pub fn confirm(&self, identity: &Identity) -> Confirmation {
        self.confirm_within(identity, self.budget().ok())
    }

    pub(crate) fn confirm_within(
        &self,
        identity: &Identity,
        budget: Option<Budget>,
    ) -> Confirmation {
        let Some(handle) = identity.claimed_handle() else {
            return Confirmation::Unclaimed;
        };
        self.discover_within(handle, budget)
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
        // Without a clock the discovery holds no answer, and a reserved handle is still refused.
        let budget = self.budget().ok();
        let discovery = self
            .discover_within(handle, budget)
            .ok_or(HandleError::Reserved)?;
        let did = match discovery.answer() {
            Answer::Did(did) => did.clone(),
            Answer::Absent => return Err(HandleError::Absent),
            Answer::Ambiguous => return Err(HandleError::Ambiguous),
            Answer::Unavailable => return Err(HandleError::Unresolved),
        };
        // An answer of a DID needs a clock, so the budget is there.
        let budget = budget.ok_or(HandleError::Unresolved)?;
        match self.identity_within(&did, budget) {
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

    /// Ask DNS and HTTPS which DID `handle` names. Both are asked, so the result also shows
    /// whether they contradict each other.
    ///
    /// `None` if the network does not admit the handle. No request is sent for it.
    #[must_use]
    pub fn discover(&self, handle: &Handle) -> Option<Discovery> {
        let budget = self.budget().ok();
        self.discover_within(handle, budget)
    }

    /// As [`discover`](Self::discover), within `budget`. Without a budget, which is the case
    /// when the host tells no time, neither answer comes.
    pub(crate) fn discover_within(
        &self,
        handle: &Handle,
        budget: Option<Budget>,
    ) -> Option<Discovery> {
        let lookup = Lookup::new(handle, self.network)?;
        let Some(budget) = budget else {
            return Some(Discovery {
                handle: handle.normalized(),
                dns: Answer::Unavailable,
                https: Answer::Unavailable,
            });
        };
        let dns = match lookup.dns_name() {
            Some(name) => match self.remaining(budget) {
                Ok(timeout) => self
                    .txt
                    .txt(&name, timeout)
                    .map_or(Answer::Unavailable, |records| {
                        Answer::from_txt(records.iter().map(String::as_str))
                    }),
                Err(_) => Answer::Unavailable,
            },
            // DNS cannot hold such a name, so it names no DID.
            None => Answer::Absent,
        };
        Some(Discovery {
            handle: handle.normalized(),
            dns,
            https: self.well_known(lookup.well_known_url(), budget),
        })
    }

    /// The time that one lookup may take, from now.
    pub(crate) fn budget(&self) -> Result<Budget, ResolveError> {
        let now = self.clock.now().map_err(ResolveError::Clock)?;
        let lookup = u64::try_from(self.lookup.as_micros()).unwrap_or(u64::MAX);
        Ok(Budget {
            until: now.micros().saturating_add(lookup),
        })
    }

    /// The time that one request of `budget` may take: the time limit of a request, or the
    /// time left in the lookup if that is less.
    fn remaining(&self, budget: Budget) -> Result<Duration, ResolveError> {
        let now = self.clock.now().map_err(ResolveError::Clock)?.micros();
        let left = budget
            .until
            .checked_sub(now)
            .filter(|left| *left > 0)
            .ok_or(ResolveError::Fetch(purrack_exchange::FetchError::Timeout))?;
        Ok(self.timeout.min(Duration::from_micros(left)))
    }

    /// The body at `url`, from that address alone, of at most `max_body` bytes.
    fn read(
        &self,
        url: &str,
        accept: &str,
        max_body: usize,
        budget: Budget,
    ) -> Result<Vec<u8>, ResolveError> {
        let response = self.get(url, accept, max_body, budget)?;
        if response.final_url.as_ref().is_some_and(|last| *last != url) {
            return Err(ResolveError::Redirected);
        }
        match response.status {
            200..=299 => Ok(response.body),
            status if is_redirect(status) => Err(ResolveError::Redirected),
            404 => Err(ResolveError::NotFound),
            410 => Err(ResolveError::Gone),
            status => Err(ResolveError::Status(status)),
        }
    }

    pub(crate) const fn network(&self) -> Network {
        self.network
    }

    /// Ask the server of a handle, and follow its redirects to servers that the network
    /// admits. All of them share `budget`.
    fn well_known(&self, mut url: String, budget: Budget) -> Answer {
        for _ in 0..=MAX_REDIRECTS {
            let Ok(response) = self.get(&url, "text/plain", SMALL_BODY, budget) else {
                return Answer::Unavailable;
            };
            let answered = response.final_url.as_deref().unwrap_or(&url);
            let Some(answered) = self.admitted(answered) else {
                return Answer::Unavailable;
            };
            let status = response.status;
            if !is_redirect(status) {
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

    fn get(
        &self,
        target: &str,
        accept: &str,
        max_body: usize,
        budget: Budget,
    ) -> Result<Fetched, ResolveError> {
        self.send(
            Verb::Get,
            target,
            &[("accept", accept)],
            &[],
            max_body,
            budget,
        )
    }

    fn send(
        &self,
        verb: Verb,
        target: &str,
        headers: &[(&'static str, &str)],
        body: &[u8],
        max_body: usize,
        budget: Budget,
    ) -> Result<Fetched, ResolveError> {
        let timeout = self.remaining(budget)?;
        self.dispatch(verb, target, headers, body, max_body, timeout)
            .map_err(ResolveError::Fetch)
    }

    /// Make one request with `timeout`. An answer over `max_body` is read as its status when
    /// that status is not a success, since the engine then needs no body of it.
    fn dispatch(
        &self,
        verb: Verb,
        target: &str,
        headers: &[(&'static str, &str)],
        body: &[u8],
        max_body: usize,
        timeout: Duration,
    ) -> Result<Fetched, FetchError> {
        let request = Fetching {
            verb,
            url: target,
            headers,
            body,
            timeout,
            max_body,
        };
        match self.fetch.fetch(request) {
            Err(FetchError::TooLarge { response, .. })
                if !(200..=299).contains(&response.status) =>
            {
                Ok(*response)
            }
            other => other,
        }
    }
}

/// Whether `status` is a redirect, which the engine follows itself to an admitted address.
const fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// The one `Location` of a redirect.
fn location(response: &Fetched) -> Option<&str> {
    let mut lines = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("location"));
    let (_, target) = lines.next()?;
    lines.next().is_none().then_some(target.as_str())
}
