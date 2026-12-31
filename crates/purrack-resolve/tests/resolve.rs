// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Lookups against recorded answers of name servers and web servers.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use std::cell::{Cell, RefCell};
use std::time::Duration;

use purrack_atproto::{Did, Handle};
use purrack_exchange::{
    Clock, Fetch, FetchError, Fetched, Fetching, TxtLookup, Unavailable, UnixTime,
};
use purrack_identity::{
    Account, AccountStatus, Answer, Confirmation, Endpoint, Identity, MethodError, Network,
    WriteRefusal,
};
use purrack_resolve::{HandleError, MAX_REDIRECTS, ResolveError, Resolver};
use purrack_testkit::Replay;

const NETWORK: Network = Network::Development;
const CAT: &str = "did:web:cat.test";
const DOG: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const MAX_SMALL: usize = 4 * 1024;
const DOG_URL: &str = "https://plc.test/did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const CAT_URL: &str = "https://cat.test/.well-known/did.json";
const HANDLE_URL: &str = "https://tom.test/.well-known/atproto-did";
const KEY: &str = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";

/// The TXT records of `_atproto.tom.test`, or no name server.
struct Dns(Option<&'static [&'static str]>);

impl TxtLookup for Dns {
    fn txt(&self, name: &str, _: Duration) -> Result<Vec<String>, Unavailable> {
        assert_eq!(name, "_atproto.tom.test");
        let records = self.0.ok_or(Unavailable {
            what: "name server",
        })?;
        Ok(records.iter().map(ToString::to_string).collect())
    }
}

const NO_DNS: Dns = Dns(None);
const NO_RECORD: Dns = Dns(Some(&[]));

fn did(text: &str) -> Did {
    Did::new(text).expect("a DID")
}

fn tom() -> Handle {
    Handle::new("tom.test").expect("a handle")
}

fn endpoint(text: &str) -> Endpoint {
    Endpoint::parse(text, NETWORK).expect("an endpoint")
}

/// A document of `id` that claims `handle` and names `host`.
fn document(id: &str, handle: &str, host: &str) -> String {
    format!(
        r##"{{"id":"{id}","alsoKnownAs":["at://{handle}"],"verificationMethod":[{{"id":"#atproto","type":"Multikey","controller":"{id}","publicKeyMultibase":"{KEY}"}}],"service":[{{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"{host}"}}]}}"##
    )
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""))
}

/// One recorded request for `url`, with the members of its answer.
fn exchange(url: &str, answer: &str) -> String {
    let accept = if url.ends_with("/.well-known/atproto-did") || url.contains("/hop") {
        "text/plain"
    } else {
        "application/did+ld+json, application/json"
    };
    format!(
        r#"{{"request":{{"method":"GET","target":"{url}","headers":[["accept","{accept}"]]}},{answer}}}"#
    )
}

fn status(url: &str, status: u16, body: &str) -> String {
    let body = quoted(body);
    exchange(
        url,
        &format!(r#""response":{{"status":{status},"body":{body}}}"#),
    )
}

fn redirect(url: &str, to: &str) -> String {
    let headers = format!(r#"[["Location","{to}"]]"#);
    exchange(
        url,
        &format!(r#""response":{{"status":302,"headers":{headers}}}"#),
    )
}

fn followed(url: &str, last: &str, body: &str) -> String {
    let body = quoted(body);
    exchange(
        url,
        &format!(r#""response":{{"status":200,"finalUrl":"{last}","body":{body}}}"#),
    )
}

fn down(url: &str) -> String {
    exchange(url, r#""transport":"refused""#)
}

/// Run `test` with exactly these exchanges.
fn with<R>(
    dns: Dns,
    exchanges: &[String],
    test: impl Fn(&Resolver<&Replay, Dns, Still>) -> R,
) -> R {
    let file = format!(r#"{{"exchanges":[{}]}}"#, exchanges.join(","));
    let replay = Replay::from_json(&file).expect("exchanges");
    let resolver = Resolver::new(&replay, dns, Still, NETWORK, endpoint("https://plc.test"));
    let result = test(&resolver);
    drop(resolver);
    assert_eq!(replay.finish(), Ok(()));
    result
}

fn find(dns: Dns, exchanges: &[String]) -> Result<Identity, HandleError> {
    with(dns, exchanges, |resolver| resolver.account_of(&tom()))
}

#[test]
fn a_handle_gives_the_account_that_names_it_back() {
    let cat = document(CAT, "tom.test", "https://pds.test");
    let dog = document(DOG, "tom.test", "https://pds.test");
    // DNS wins over the other account that HTTPS names.
    let found = find(
        Dns(Some(&["v=spf1", "did=did:plc:ewvi7nxzyoun6zhxrhs64oiz"])),
        &[status(HANDLE_URL, 200, CAT), status(DOG_URL, 200, &dog)],
    );
    assert_eq!(found.map(|found| found.did().clone()), Ok(did(DOG)));
    // HTTPS decides on a host without DNS.
    let found = find(
        NO_DNS,
        &[status(HANDLE_URL, 200, CAT), status(CAT_URL, 200, &cat)],
    );
    assert_eq!(found.map(|found| found.did().clone()), Ok(did(CAT)));
}

#[test]
fn a_handle_without_an_account_says_why() {
    let other = document(CAT, "other.test", "https://pds.test");
    let named = status(HANDLE_URL, 200, CAT);
    for (dns, exchanges, error) in [
        (
            NO_RECORD,
            vec![status(HANDLE_URL, 404, "")],
            HandleError::Absent,
        ),
        (
            NO_DNS,
            vec![status(HANDLE_URL, 404, "")],
            HandleError::Unresolved,
        ),
        (
            NO_RECORD,
            vec![status(HANDLE_URL, 503, "")],
            HandleError::Unresolved,
        ),
        (NO_RECORD, vec![down(HANDLE_URL)], HandleError::Unresolved),
        (
            Dns(Some(&["did=did:web:a.test", "did=did:web:b.test"])),
            vec![named.clone()],
            HandleError::Ambiguous,
        ),
        (
            NO_RECORD,
            vec![named.clone(), status(CAT_URL, 200, &other)],
            HandleError::Unclaimed(did(CAT)),
        ),
        (
            NO_RECORD,
            vec![named, status(CAT_URL, 404, "")],
            HandleError::Did(did(CAT), ResolveError::NotFound),
        ),
    ] {
        assert_eq!(find(dns, &exchanges), Err(error));
    }
}

#[test]
fn a_name_that_the_network_does_not_admit_gets_no_request() {
    with(NO_DNS, &[], |resolver| {
        let local = Handle::new("printer.local").expect("a handle");
        assert_eq!(resolver.discover(&local), None);
        assert_eq!(resolver.account_of(&local), Err(HandleError::Reserved));
        for (text, error) in [
            ("did:web:printer.local", MethodError::Invalid),
            ("did:web:127.0.0.1", MethodError::Invalid),
            ("did:key:z6Mk", MethodError::Unsupported),
        ] {
            let refused = resolver.identity(&did(text));
            assert_eq!(refused, Err(ResolveError::Method(error)), "{text}");
        }
    });
}

#[test]
fn a_handle_lookup_follows_redirects_to_admitted_hosts_only() {
    let answer = |exchanges: &[String]| {
        with(NO_RECORD, exchanges, |resolver| {
            resolver.discover(&tom()).expect("an admitted handle").https
        })
    };
    // A relative target, then one with a fragment, which is no part of a request.
    let hops = [
        redirect(HANDLE_URL, "/hop/1"),
        redirect("https://tom.test/hop/1", "https://web.test/hop/2#did"),
        status("https://web.test/hop/2", 200, CAT),
    ];
    assert_eq!(answer(&hops), Answer::Did(did(CAT)));
    // The recorded list is complete, so a request to one of these would fail the test.
    for target in [
        "http://127.0.0.1/hop",
        "https://169.254.169.254/hop",
        "https://printer.local/hop",
        "https://tom@web.test/hop",
        "file:///etc/passwd",
    ] {
        let refused = answer(&[redirect(HANDLE_URL, target)]);
        assert_eq!(refused, Answer::Unavailable, "{target}");
        let refused = answer(&[followed(HANDLE_URL, target, CAT)]);
        assert_eq!(refused, Answer::Unavailable, "{target}");
    }
    let mut hops = vec![redirect(HANDLE_URL, "/hop/1")];
    for hop in 1..=MAX_REDIRECTS {
        let url = format!("https://tom.test/hop/{hop}");
        hops.push(redirect(&url, &format!("/hop/{}", hop + 1)));
    }
    assert_eq!(answer(&hops), Answer::Unavailable);
    let two =
        r#""response":{"status":302,"headers":[["Location","/hop/1"],["Location","/hop/2"]]}"#;
    assert_eq!(answer(&[exchange(HANDLE_URL, two)]), Answer::Unavailable);
}

/// A host whose requests must have the limit of the resolver.
struct Timed<'a>(&'a Replay);

const LIMIT: Duration = Duration::from_millis(1234);

impl Fetch for Timed<'_> {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        assert_eq!(request.timeout, LIMIT);
        (&self.0).fetch(request)
    }
}

/// A clock that always reads the same time. The lookups of most tests need no more.
#[derive(Clone, Copy, Debug)]
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(1_000_000))
    }
}

/// A host whose clock moves on by 40 seconds at each request. It records the time limit of
/// each request, and answers from the recorded exchanges.
#[derive(Clone, Copy)]
struct Slow<'a> {
    replay: &'a Replay,
    now: &'a Cell<u64>,
    limits: &'a RefCell<Vec<Duration>>,
}

impl Fetch for Slow<'_> {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        self.limits.borrow_mut().push(request.timeout);
        self.now.set(self.now.get() + 40_000_000);
        (&self.replay).fetch(request)
    }
}

impl Clock for Slow<'_> {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(self.now.get()))
    }
}

impl TxtLookup for Slow<'_> {
    fn txt(&self, _: &str, _: Duration) -> Result<Vec<String>, Unavailable> {
        Ok(Vec::new())
    }
}

#[test]
fn a_body_over_its_limit_is_refused_as_too_large() {
    let long = "x".repeat(purrack_identity::MAX_DOCUMENT_BYTES + 1);
    let answer = with(NO_DNS, &[status(DOG_URL, 200, &long)], |resolver| {
        resolver.identity(&did(DOG))
    });
    let limit = purrack_identity::MAX_DOCUMENT_BYTES;
    assert!(
        matches!(
            answer,
            Err(ResolveError::Fetch(FetchError::TooLarge { limit: seen, .. })) if seen == limit
        ),
        "a success over the limit is refused"
    );
}

/// An answer that is not a success gives its status whatever its length, so that the server
/// still says that the DID or the handle has no record.
#[test]
fn an_error_page_of_any_length_keeps_its_status() {
    let long = "x".repeat(purrack_identity::MAX_DOCUMENT_BYTES + 1);
    for code in [404, 410] {
        let answer = with(NO_DNS, &[status(DOG_URL, code, &long)], |resolver| {
            resolver.identity(&did(DOG))
        });
        assert!(
            answer.is_err_and(|error| error.is_absence()),
            "status {code} gives no document"
        );
    }
    let answer = with(NO_DNS, &[status(HANDLE_URL, 404, &long)], |resolver| {
        resolver.discover(&tom()).map(|discovery| discovery.https)
    });
    assert_eq!(answer, Some(Answer::Absent));
}

/// A redirect is followed whatever the length of its body.
#[test]
fn a_redirect_with_a_long_body_is_still_followed() {
    const ONE: &str = "https://web.test/hop1";
    let long = "x".repeat(MAX_SMALL + 1);
    let to_one = exchange(
        HANDLE_URL,
        &format!(
            r#""response":{{"status":302,"headers":[["Location","{ONE}"]],"body":{}}}"#,
            quoted(&long)
        ),
    );
    let answer = with(NO_DNS, &[to_one, status(ONE, 200, CAT)], |resolver| {
        resolver.discover(&tom()).map(|discovery| discovery.https)
    });
    assert_eq!(answer, Some(Answer::Did(did(CAT))));
}

/// A handle answer over its limit gives no DID, even when its first part is one.
#[test]
fn a_handle_answer_over_its_limit_is_not_read() {
    let padded = format!("{CAT}{}", " ".repeat(MAX_SMALL));
    let answer = with(NO_DNS, &[status(HANDLE_URL, 200, &padded)], |resolver| {
        resolver.discover(&tom()).map(|discovery| discovery.https)
    });
    assert_eq!(answer, Some(Answer::Unavailable));
}

#[test]
fn a_lookup_has_one_deadline_across_its_redirects() {
    const ONE: &str = "https://web.test/hop1";
    const TWO: &str = "https://web.test/hop2";
    let handle = Handle::new("tom.test").expect("a handle");
    let exchanges = [
        redirect(HANDLE_URL, ONE),
        redirect(ONE, TWO),
        status(TWO, 200, CAT),
    ];
    let file = format!(r#"{{"exchanges":[{}]}}"#, exchanges.join(","));
    let replay = Replay::from_json(&file).expect("exchanges");
    let now = Cell::new(0);
    let limits = RefCell::new(Vec::new());
    let host = Slow {
        replay: &replay,
        now: &now,
        limits: &limits,
    };
    let resolver = Resolver::new(host, host, host, NETWORK, endpoint("https://plc.test"))
        .with_deadline(Duration::from_secs(60));
    let discovery = resolver.discover(&handle).expect("an admitted handle");
    // The first request has the whole time limit of a request. The second has what the lookup
    // has left, which is 20 seconds. The third would start after the deadline, so it is not
    // sent.
    assert_eq!(discovery.https, Answer::Unavailable);
    assert_eq!(
        *limits.borrow(),
        [Duration::from_secs(30), Duration::from_secs(20)]
    );
    let unmet = replay.finish().expect_err("the last request was not sent");
    assert_eq!(unmet.unused, [format!("GET {TWO}")]);
}

impl TxtLookup for Timed<'_> {
    fn txt(&self, _: &str, timeout: Duration) -> Result<Vec<String>, Unavailable> {
        assert_eq!(timeout, LIMIT);
        Ok(Vec::new())
    }
}

#[test]
fn a_public_handle_resolves_at_the_default_port_within_the_time_limit() {
    const URL: &str = "https://tom.example.com/.well-known/atproto-did";
    let handle = Handle::new("tom.example.com").expect("a handle");
    for (port, expected) in [
        (":443", Answer::Did(did(CAT))),
        ("", Answer::Did(did(CAT))),
        (":22", Answer::Unavailable),
        (":8443", Answer::Unavailable),
    ] {
        let target = format!("https://web.example.com{port}/hop");
        let mut redirected = vec![redirect(URL, &target)];
        if expected != Answer::Unavailable {
            redirected.push(status(&target, 200, CAT));
        }
        for exchanges in [redirected, vec![followed(URL, &target, CAT)]] {
            let file = format!(r#"{{"exchanges":[{}]}}"#, exchanges.join(","));
            let replay = Replay::from_json(&file).expect("exchanges");
            let directory = endpoint("https://plc.test");
            let (http, dns) = (Timed(&replay), Timed(&replay));
            let resolver =
                Resolver::new(http, dns, Still, Network::Public, directory).with_timeout(LIMIT);
            let discovery = resolver.discover(&handle).expect("an admitted handle");
            assert_eq!(discovery.https, expected, "{target}");
            assert_eq!(replay.finish(), Ok(()));
        }
    }
}

#[test]
fn a_document_comes_from_its_own_address_and_is_about_its_did() {
    let cat = document(CAT, "tom.test", "https://pds.test");
    let dog = document(DOG, "tom.test", "https://pds.test");
    let read = |exchange: String| {
        with(NO_DNS, &[exchange], |resolver| {
            resolver
                .identity(&did(CAT))
                .map(|identity| identity.did().clone())
        })
    };
    assert_eq!(read(followed(CAT_URL, CAT_URL, &cat)), Ok(did(CAT)));
    let elsewhere = "https://web.test/did.json";
    for exchange in [
        redirect(CAT_URL, elsewhere),
        followed(CAT_URL, elsewhere, &cat),
    ] {
        assert_eq!(read(exchange), Err(ResolveError::Redirected));
    }
    let other = read(status(CAT_URL, 200, &dog));
    assert!(matches!(other, Err(ResolveError::Document(_))), "{other:?}");
    assert_eq!(
        read(status(CAT_URL, 429, "")),
        Err(ResolveError::Status(429))
    );
    assert_eq!(
        read(status(CAT_URL, 304, "")),
        Err(ResolveError::Status(304))
    );
}

#[test]
fn a_stale_host_loses_the_right_to_write_and_an_outage_takes_nothing() {
    let old = document(DOG, "tom.test", "https://old.test");
    let new = document(DOG, "tom.test", "https://new.test");
    let host = endpoint("https://old.test");
    let read = |answer| with(NO_DNS, &[answer], |resolver| resolver.identity(&did(DOG)));
    let first = read(status(DOG_URL, 200, &old)).expect("the first document");
    let key = *first.signing_key().expect("a key");
    let account = Account::new(first, AccountStatus::ACTIVE, 0);
    let after = |answer: String| {
        with(NO_DNS, &[answer], |resolver| {
            let mut account = account.clone();
            let result = resolver.refresh(&mut account, 100);
            (result, account.check_writer(&host, &key, 200, 1000))
        })
    };

    assert_eq!(after(status(DOG_URL, 200, &old)), (Ok(true), Ok(())));
    let moved = WriteRefusal::OtherHost(endpoint("https://new.test"));
    assert_eq!(after(status(DOG_URL, 200, &new)), (Ok(true), Err(moved)));
    let stale = Err(WriteRefusal::Stale);
    assert_eq!(
        after(status(DOG_URL, 410, "")),
        (Err(ResolveError::Gone), stale.clone())
    );
    assert_eq!(
        after(status(DOG_URL, 404, "")),
        (Err(ResolveError::NotFound), stale)
    );
    // The clock went back below the time of the last document. A later lookup counts again.
    for (code, error) in [(404, ResolveError::NotFound), (410, ResolveError::Gone)] {
        let answers = [status(DOG_URL, code, ""), status(DOG_URL, 200, &old)];
        with(NO_DNS, &answers, |resolver| {
            let mut account = account.clone();
            assert_eq!(resolver.refresh(&mut account, -50), Err(error.clone()));
            let write = |account: &Account| account.check_writer(&host, &key, 10, 1000);
            assert_eq!(write(&account), Err(WriteRefusal::Stale));
            assert_eq!(resolver.refresh(&mut account, 5), Ok(true));
            assert_eq!(write(&account), Ok(()));
        });
    }
    // A document that differs counts then too, and an equal one changes nothing.
    for (text, write) in [(&new, Err(WriteRefusal::Stale)), (&old, Ok(()))] {
        with(NO_DNS, &[status(DOG_URL, 200, text)], |resolver| {
            let mut account = account.clone();
            assert_eq!(resolver.refresh(&mut account, -50), Ok(false));
            assert_eq!(account.check_writer(&host, &key, 10, 1000), write);
        });
    }
    let (outage, write) = after(down(DOG_URL));
    assert!(matches!(outage, Err(ResolveError::Fetch(_))), "{outage:?}");
    assert_eq!(write, Ok(()));
}

#[test]
fn a_reassigned_handle_is_not_confirmed_and_an_outage_leaves_it_open() {
    let dog = document(DOG, "tom.test", "https://pds.test");
    let confirm = |dns, answer| {
        with(dns, &[status(DOG_URL, 200, &dog), answer], |resolver| {
            let identity = resolver.identity(&did(DOG)).expect("a document");
            resolver.confirm(&identity)
        })
    };
    assert_eq!(
        confirm(NO_RECORD, status(HANDLE_URL, 200, DOG)),
        Confirmation::Confirmed(tom())
    );
    assert_eq!(
        confirm(NO_RECORD, status(HANDLE_URL, 200, CAT)),
        Confirmation::Reassigned(did(CAT))
    );
    assert_eq!(confirm(NO_DNS, down(HANDLE_URL)), Confirmation::Unresolved);
}
