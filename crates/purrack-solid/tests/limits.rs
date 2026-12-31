// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The body limit and the time limit of each request.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use purrack_acl::wac::DiscoveryError;
use purrack_exchange::{
    Clock, Entropy, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime,
};
use purrack_notify::{Features, SubscriptionRequest};
use purrack_oidc::{Application, Grant, P256ProofKey, Provider, Tokens};
use purrack_solid::{
    Client, DEFAULT_MAX_BODY, MAX_DOCUMENT_BODY, MAX_SMALL_BODY, ReadError, Session,
};
use purrack_testkit::Replay;

const NOTE: &str = "https://pod.test/note";
const METADATA: &str = r#"{
    "issuer": "https://login.test/",
    "authorization_endpoint": "https://login.test/auth",
    "token_endpoint": "https://login.test/token",
    "jwks_uri": "https://login.test/keys",
    "scopes_supported": ["openid", "webid"],
    "response_types_supported": ["code"],
    "code_challenge_methods_supported": ["S256"],
    "grant_types_supported": ["authorization_code", "client_credentials"],
    "dpop_signing_alg_values_supported": ["ES256"]
}"#;

/// Keeps the limits of each request. Each answer is an empty Turtle document that links to
/// an access control document and to a description.
#[derive(Default)]
struct Recorder(RefCell<Vec<(Duration, usize)>>);

impl Fetch for &Recorder {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        let limits = (request.timeout, request.max_body);
        self.0.borrow_mut().push(limits);
        let links = "</acl>; rel=\"acl\", </about>; rel=\"describedby\"";
        Ok(Fetched {
            status: 200,
            headers: vec![
                ("content-type".to_owned(), "text/turtle".to_owned()),
                ("link".to_owned(), links.to_owned()),
            ],
            final_url: None,
            body: Vec::new(),
        })
    }
}

/// A clock that each attempt of a request moves, and bytes for a proof.
#[derive(Default)]
struct Time(Cell<u64>);

impl Clock for &Time {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(self.0.get()))
    }
}

impl Entropy for &Time {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        out.fill(1);
        Ok(())
    }
}

#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn key() -> P256ProofKey {
    P256ProofKey::from_scalar(&[1; 32]).expect("a key")
}

/// INVARIANT: no request goes out without the limit of its kind and the time of the client.
#[test]
fn each_request_carries_the_limit_of_its_kind_and_the_time_of_the_client() {
    const ANY: usize = 7;
    let host = Recorder::default();
    let time = Time::default();
    let timeout = Duration::from_secs(3);
    let client = Client::new(&host, &time);
    let client = client.with_timeout(timeout).with_max_body(ANY);
    let sent = |operation: &str, expected: &[usize]| {
        let expected: Vec<_> = expected.iter().map(|limit| (timeout, *limit)).collect();
        assert_eq!(host.0.take(), expected, "{operation}");
    };

    client.get(NOTE).expect("a resource");
    sent("get", &[ANY]);
    client.profile(NOTE).expect("a profile");
    sent("profile", &[MAX_DOCUMENT_BODY]);
    client.container("https://pod.test/").expect("a listing");
    sent("container", &[MAX_DOCUMENT_BODY]);
    client.type_index(NOTE).expect("an index");
    sent("type_index", &[MAX_DOCUMENT_BODY]);
    client.storage_of(NOTE).expect("an answer");
    sent("storage_of", &[MAX_SMALL_BODY, MAX_SMALL_BODY]);
    client.access_control(NOTE).expect("a document");
    sent("access_control", &[MAX_SMALL_BODY, MAX_DOCUMENT_BODY]);
    client.notification_descriptions(NOTE).expect("no fault");
    sent(
        "notification_descriptions",
        &[MAX_SMALL_BODY, MAX_DOCUMENT_BODY],
    );
    let subscription = SubscriptionRequest {
        channel_type: "WebSocketChannel2023".to_owned(),
        topics: vec![NOTE.to_owned()],
        send_to: None,
        features: Features::default(),
    };
    // The answers of three of these are no channel, no metadata and no token.
    let write = purrack_write::delete(NOTE, None).expect("a request");
    let _written = client.write(&write).expect("an answer");
    sent("write", &[MAX_SMALL_BODY]);
    client.subscribe(NOTE, &subscription).expect_err("Turtle");
    sent("subscribe", &[MAX_SMALL_BODY]);
    client
        .post_to_inbox(NOTE, "text/turtle", b"")
        .expect("a delivery");
    sent("post_to_inbox", &[MAX_SMALL_BODY]);
    client
        .provider("https://login.test/")
        .expect_err("no metadata");
    sent("provider", &[MAX_SMALL_BODY]);
    let provider = Provider::read(METADATA, "https://login.test/").expect("a provider");
    let grant = Grant::agent(&provider).expect("a grant");
    let application = Application {
        id: "agent",
        secret: Some("s1"),
    };
    client
        .tokens(&provider, application, &grant, &key(), &&time)
        .expect_err("no token");
    sent("tokens", &[MAX_SMALL_BODY]);

    Client::new(&host, &time).get(NOTE).expect("a resource");
    assert_eq!(host.0.take(), [(Duration::from_secs(30), DEFAULT_MAX_BODY)]);
}

/// INVARIANT: a success is given whole or not at all, and a refusal keeps its status.
#[test]
fn an_answer_over_its_limit_is_an_error_and_a_refusal_keeps_its_status() {
    let file = r#"{"exchanges": [
        {"request": {"method": "GET", "target": "https://pod.test/fits", "headers": [["accept", "*/*"]]},
         "response": {"status": 200, "body": "1234"}},
        {"request": {"method": "GET", "target": "https://pod.test/long", "headers": [["accept", "*/*"]]},
         "response": {"status": 200, "headers": [["Set-Cookie", "cookie-value"]], "body": "12345"}},
        {"request": {"method": "GET", "target": "https://pod.test/refused", "headers": [["accept", "*/*"]]},
         "response": {"status": 403, "headers": [["Allow", "GET"]], "body": "12345"}}
    ]}"#;
    let replay = Replay::from_json(file).expect("exchanges");
    let time = Time::default();
    let client = Client::new(&replay, &time).with_max_body(4);
    let fits = client.get("https://pod.test/fits").expect("the resource");
    assert_eq!(fits.body(), b"1234");
    let long = client.get("https://pod.test/long").expect_err("too long");
    assert!(matches!(
        &long,
        ReadError::Exchange { failure: FetchError::TooLarge { limit: 4, response }, .. }
            if response.status == 200
    ));
    let shown = format!("{long} {long:?}");
    assert!(!shown.contains("cookie-value"), "{shown}");
    let refused = client.get("https://pod.test/refused");
    assert!(matches!(
        refused,
        Err(ReadError::Status(response))
            if response.status() == 403
                && response.header("allow") == Some("GET")
                && response.body().is_empty()
    ));
    assert_eq!(replay.finish(), Ok(()));
}

/// Refuses the first attempt for its nonce, with a body over the limit, and takes the second.
struct Demanding<'a> {
    time: &'a Time,
    takes: Duration,
    timeouts: &'a RefCell<Vec<Duration>>,
}

impl Fetch for Demanding<'_> {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        self.timeouts.borrow_mut().push(request.timeout);
        let takes = u64::try_from(self.takes.as_micros()).unwrap_or(u64::MAX);
        self.time.0.set(self.time.0.get() + takes);
        let answer = |status, headers| Fetched {
            status,
            headers,
            final_url: None,
            body: Vec::new(),
        };
        if self.timeouts.borrow().len() > 1 {
            return Ok(answer(200, Vec::new()));
        }
        let challenge = "DPoP error=\"use_dpop_nonce\"";
        let headers = vec![
            ("dpop-nonce".to_owned(), "n1".to_owned()),
            ("www-authenticate".to_owned(), challenge.to_owned()),
        ];
        Err(FetchError::TooLarge {
            limit: request.max_body,
            response: Box::new(answer(401, headers)),
        })
    }
}

/// INVARIANT: a session keeps the time limit of one request across its two attempts.
#[test]
fn a_nonce_refusal_over_its_limit_is_tried_again_in_the_time_that_is_left() {
    let seconds = Duration::from_secs;
    let read = |takes| {
        let time = Time::default();
        let timeouts = RefCell::default();
        let host = Demanding {
            time: &time,
            takes,
            timeouts: &timeouts,
        };
        let tokens = Tokens::read(true, r#"{"access_token":"a2","token_type":"DPoP"}"#);
        let session = Session::new(host, &tokens.expect("a token"), key(), &time);
        let session = session.allow(NOTE).expect("an origin");
        let client = Client::new(session, &time).with_timeout(seconds(10));
        let outcome = client.get(NOTE).map(|resource| resource.status());
        (outcome, timeouts.take())
    };
    let (outcome, timeouts) = read(seconds(4));
    assert_eq!(outcome.expect("the second answer"), 200);
    assert_eq!(timeouts, [seconds(10), seconds(6)]);

    // The first attempt used all of the time, so no second one is sent.
    let (outcome, timeouts) = read(seconds(10));
    assert!(matches!(
        outcome,
        Err(ReadError::Exchange {
            failure: FetchError::Timeout,
            ..
        })
    ));
    assert_eq!(timeouts, [seconds(10)]);
}

/// Takes time for each request, and says that each body is over the limit. `Link` names the
/// root as a storage, and an access control document for each resource.
struct Long<'a> {
    time: &'a Time,
    takes: Duration,
    sent: RefCell<Vec<(String, Duration)>>,
}

impl<'a> Long<'a> {
    fn new(time: &'a Time, takes: Duration) -> Self {
        Self {
            time,
            takes,
            sent: RefCell::default(),
        }
    }
}

impl Fetch for &Long<'_> {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        let sent = (request.url.to_owned(), request.timeout);
        self.sent.borrow_mut().push(sent);
        let takes = u64::try_from(self.takes.as_micros()).unwrap_or(u64::MAX);
        self.time.0.set(self.time.0.get() + takes);
        let links = match request.url {
            "https://pod.test/" => "<http://www.w3.org/ns/pim/space#Storage>; rel=\"type\"",
            _ => "</acl>; rel=\"acl\", </about>; rel=\"describedby\"",
        };
        Err(FetchError::TooLarge {
            limit: request.max_body,
            response: Box::new(Fetched {
                status: 200,
                headers: vec![("link".to_owned(), links.to_owned())],
                final_url: None,
                body: Vec::new(),
            }),
        })
    }
}

/// INVARIANT: only a read that needs no body takes a success whose body is over its limit.
#[test]
fn a_long_resource_has_a_storage_and_links_and_a_long_document_is_refused() {
    let time = Time::default();
    let host = Long::new(&time, Duration::ZERO);
    let client = Client::new(&host, &time);
    let too_long = |error: &ReadError, at: &str| {
        matches!(
            error,
            ReadError::Exchange { url, failure: FetchError::TooLarge { .. } } if url == at
        )
    };
    let storage = client.storage_of(NOTE).expect("an answer");
    assert_eq!(storage.as_deref(), Some("https://pod.test/"));
    // The link of the long resource leads to a document, which is needed whole.
    let error = client.access_control(NOTE).expect_err("a long document");
    assert!(too_long(&error, "https://pod.test/acl"), "{error}");
    let error = client.notification_descriptions(NOTE);
    let error = error.expect_err("a long description");
    assert!(too_long(&error, "https://pod.test/about"), "{error}");
    let error = client.get(NOTE).expect_err("a long resource");
    assert!(too_long(&error, NOTE), "{error}");
}

/// INVARIANT: the requests of one call share its deadline, and none is sent after it.
#[test]
fn a_call_gives_each_request_the_time_it_has_left_and_stops_at_its_deadline() {
    let seconds = Duration::from_secs;
    let time = Time::default();
    let host = Long::new(&time, seconds(4));
    let client = Client::new(&host, &time);
    let client = client.with_timeout(seconds(5)).with_deadline(seconds(8));
    let timeouts = || -> Vec<_> { host.sent.take().into_iter().map(|(_, time)| time).collect() };

    // The third request of the walk would start at the deadline.
    let error = client.storage_of("https://pod.test/a/b/c");
    assert!(matches!(
        error,
        Err(ReadError::Exchange { url, failure: FetchError::Timeout })
            if url == "https://pod.test/a/"
    ));
    assert_eq!(timeouts(), [seconds(5), seconds(4)]);

    // The next call has a deadline of its own. It ends at the document of the first resource,
    // which is too long.
    let error = client.wac_effective(NOTE, "https://pod.test/");
    assert!(error.is_err());
    assert_eq!(timeouts(), [seconds(5), seconds(4)]);
}

/// A status, header fields and a body.
type Answer = (u16, Vec<(&'static str, &'static str)>, &'static str);

/// Takes four seconds for each request, and answers as `answer` says for its URL and its
/// number, which counts from zero.
struct Steps<'a> {
    time: &'a Time,
    answer: fn(&str, usize) -> Answer,
    timeouts: RefCell<Vec<Duration>>,
}

impl Fetch for &Steps<'_> {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        let number = self.timeouts.borrow().len();
        self.timeouts.borrow_mut().push(request.timeout);
        self.time.0.set(self.time.0.get() + 4_000_000);
        let (status, headers, body) = (self.answer)(request.url, number);
        let headers = headers.into_iter();
        Ok(Fetched {
            status,
            headers: headers
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            final_url: None,
            body: body.into(),
        })
    }
}

/// INVARIANT: the steps of a walk for the rules share one deadline.
#[test]
fn a_walk_for_the_rules_has_one_deadline_across_its_steps() {
    let seconds = Duration::from_secs;
    let time = Time::default();
    // Each resource names a document, and no document exists.
    let host = Steps {
        time: &time,
        answer: |url, _| match url {
            "https://pod.test/acl" => (404, Vec::new(), ""),
            _ => (200, vec![("link", "</acl>; rel=\"acl\"")], ""),
        },
        timeouts: RefCell::default(),
    };
    let client = Client::new(&host, &time);
    let client = client.with_timeout(seconds(5)).with_deadline(seconds(14));
    let error = client.wac_effective("https://pod.test/a/b/c", "https://pod.test/");
    assert!(matches!(
        error,
        Err(DiscoveryError::Fetch(ReadError::Exchange { url, failure: FetchError::Timeout }))
            if url == "https://pod.test/a/"
    ));
    assert_eq!(host.timeouts.take(), [5, 5, 5, 2].map(seconds));
}

/// INVARIANT: the second attempt for a token gets the time that the first one left.
#[test]
fn both_attempts_for_a_token_share_one_deadline() {
    let seconds = Duration::from_secs;
    let time = Time::default();
    let host = Steps {
        time: &time,
        answer: |_, number| {
            if number == 0 {
                let headers = vec![("dpop-nonce", "n1")];
                return (400, headers, r#"{"error":"use_dpop_nonce"}"#);
            }
            let token = r#"{"access_token":"a2","token_type":"DPoP"}"#;
            (200, Vec::new(), token)
        },
        timeouts: RefCell::default(),
    };
    let client = Client::new(&host, &time);
    let client = client.with_timeout(seconds(5)).with_deadline(seconds(7));
    let provider = Provider::read(METADATA, "https://login.test/").expect("a provider");
    let grant = Grant::agent(&provider).expect("a grant");
    let application = Application {
        id: "agent",
        secret: Some("s1"),
    };
    client
        .tokens(&provider, application, &grant, &key(), &&time)
        .expect("the tokens");
    assert_eq!(host.timeouts.take(), [5, 3].map(seconds));
}

/// INVARIANT: the descriptions of a resource share the deadline of the call.
#[test]
fn the_descriptions_of_a_resource_share_one_deadline() {
    let seconds = Duration::from_secs;
    let time = Time::default();
    // Each target is Turtle, so it is passed over and the next one is read.
    let host = Steps {
        time: &time,
        answer: |_, _| {
            let links = "</d1>; rel=\"describedby\", </d2>; rel=\"describedby\"";
            let headers = vec![("content-type", "text/turtle"), ("link", links)];
            (200, headers, "")
        },
        timeouts: RefCell::default(),
    };
    let client = Client::new(&host, &time);
    let client = client.with_timeout(seconds(5)).with_deadline(seconds(7));
    let error = client.notification_descriptions(NOTE);
    assert!(matches!(
        error,
        Err(ReadError::Exchange { url, failure: FetchError::Timeout })
            if url == "https://pod.test/d2"
    ));
    assert_eq!(host.timeouts.take(), [5, 3].map(seconds));
}

/// INVARIANT: without a clock a call with a deadline fails before its first request.
#[test]
fn a_host_without_a_clock_gives_a_typed_error_for_a_call_with_a_deadline() {
    struct NoClock;
    impl Clock for NoClock {
        fn now(&self) -> Result<UnixTime, Unavailable> {
            Err(Unavailable { what: "clock" })
        }
    }
    let host = Recorder::default();
    let client = Client::new(&host, NoClock);
    assert!(matches!(client.storage_of(NOTE), Err(ReadError::Clock(_))));
    assert_eq!(host.0.take(), []);
    // One request needs no deadline.
    client.get(NOTE).expect("a resource");
}
