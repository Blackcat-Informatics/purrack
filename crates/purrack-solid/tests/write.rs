// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Writes through the client, over recorded exchanges of a synthetic pod.

use std::cell::RefCell;

use purrack_exchange::{
    Clock, Entropy, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime,
};
use purrack_oidc::{P256ProofKey, Tokens};
use purrack_solid::{Client, ReadError, Session};
use purrack_testkit::Replay;
use purrack_write::{
    GraphFormat, Outcome, Patch, PatchError, Precondition, RequestError, Term, Triple, create,
    create_container, create_in_container, delete, patch_request, put_graph, replace,
};

const NOTE: &str = "https://pod.test/notes/a";
const NOTES: &str = "https://pod.test/notes/";
const TURTLE: &str = "text/turtle";
const REIFIES: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";

/// A clock that stands still, and the same bytes for each proof.
#[derive(Clone, Copy)]
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(0))
    }
}

impl Entropy for Still {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        out.fill(1);
        Ok(())
    }
}

fn iri(text: &str) -> Term {
    Term::Iri(text.to_owned())
}

fn status(object: Term) -> Triple {
    Triple {
        subject: iri(NOTE),
        predicate: iri("https://terms.test/status"),
        object,
    }
}

/// Changes the status of the note, whatever it was, to "done".
fn patch() -> Patch {
    Patch {
        conditions: vec![status(Term::Variable("s".to_owned()))],
        deletes: vec![status(Term::Variable("s".to_owned()))],
        inserts: vec![status(Term::Literal("\"done\"".to_owned()))],
        ..Patch::default()
    }
}

#[test]
fn the_recorded_writes_give_the_outcome_that_the_server_states() {
    let replay = Replay::from_json(include_str!("pod/write.json")).expect("exchanges");
    let client = Client::new(&replay, Still);
    let first = b"<> <https://terms.test/status> \"new\" .".to_vec();

    let new = create(NOTE, TURTLE, first).expect("a request");
    let made = client.write(&new).expect("an answer");
    assert_eq!(made.outcome, Outcome::Written);
    assert_eq!(made.response.status(), 201);
    let etag = made.response.header("etag").expect("an entity tag");
    // The same creation meets the resource that the first one made.
    let again = client.write(&new).expect("an answer");
    assert_eq!(again.outcome, Outcome::PreconditionFailed);

    let change = |etag| replace(NOTE, etag, TURTLE, Vec::new()).expect("a request");
    let stale = client.write(&change("\"v0\"")).expect("an answer");
    assert_eq!(stale.outcome, Outcome::PreconditionFailed);
    let fresh = client.write(&change(etag)).expect("an answer");
    assert_eq!(fresh.outcome, Outcome::Written);

    let change = patch_request(NOTE, None, &patch(), "text/n3").expect("a request");
    let changed = client.write(&change).expect("an answer");
    assert_eq!(changed.outcome, Outcome::Written);
    // The condition of the patch does not hold a second time.
    let unmatched = client.write(&change).expect("an answer");
    assert_eq!(unmatched.outcome, Outcome::Unprocessable);

    let container = create_container("https://pod.test/notes/old/").expect("a request");
    let container = client.write(&container).expect("an answer");
    assert_eq!(container.outcome, Outcome::Written);
    let posted = create_in_container(NOTES, "text/plain", b"one".to_vec()).expect("a request");
    let posted = client.write(&posted).expect("an answer");
    assert_eq!(posted.response.header("location"), Some("/notes/b"));

    let full = client.write(&delete(NOTES, None).expect("a request"));
    assert_eq!(full.expect("an answer").outcome, Outcome::Conflict);
    let gone = client.write(&delete(NOTE, None).expect("a request"));
    assert_eq!(gone.expect("an answer").outcome, Outcome::Written);
    assert_eq!(replay.finish(), Ok(()));
}

/// INVARIANT: the client can send only a request, and no request exists for a refused graph.
#[test]
fn a_graph_with_a_reifier_is_refused_and_the_same_graph_without_it_is_sent() {
    let file = r#"{"exchanges": [
        {"request": {"method": "PUT", "target": "https://pod.test/notes/a",
                     "headers": [["content-type", "text/turtle"], ["if-none-match", "*"]],
                     "body": "1 triple"},
         "response": {"status": 201}}
    ]}"#;
    let replay = Replay::from_json(file).expect("exchanges");
    let plain = status(iri("https://terms.test/new"));
    let reifier = Triple {
        subject: iri("https://pod.test/claim"),
        predicate: iri(REIFIES),
        object: Term::Triple(Box::new(plain.clone())),
    };
    let put = |graph: &[Triple]| {
        let encode =
            |_: GraphFormat, graph: &[Triple]| Ok(format!("{} triple", graph.len()).into_bytes());
        put_graph(
            NOTE,
            GraphFormat::Turtle,
            Precondition::CreateOnly,
            graph,
            encode,
        )
    };
    let refused = put(&[plain.clone(), reifier]);
    assert!(matches!(
        refused,
        Err(RequestError::Graph {
            format: GraphFormat::Turtle
        })
    ));
    let sent = Client::new(&replay, Still).write(&put(&[plain]).expect("a request"));
    assert_eq!(sent.expect("an answer").outcome, Outcome::Written);

    let mut blank = patch();
    blank.inserts = vec![status(Term::Blank("b".to_owned()))];
    let refused = patch_request(NOTE, None, &blank, "text/n3");
    assert!(matches!(
        refused,
        Err(RequestError::Patch(PatchError::BlankNode { .. }))
    ));
    assert_eq!(replay.finish(), Ok(()));
}

/// Gives one answer to each request, and keeps the method and the proof of each.
struct Host {
    answer: Result<Fetched, FetchError>,
    sent: RefCell<Vec<(String, Option<String>)>>,
}

impl Fetch for &Host {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        let proof = request.headers.iter().find(|(name, _)| *name == "dpop");
        let proof = proof.map(|(_, proof)| (*proof).to_owned());
        let sent = (request.verb.as_str().to_owned(), proof);
        self.sent.borrow_mut().push(sent);
        self.answer.clone()
    }
}

fn host(answer: Result<Fetched, FetchError>) -> Host {
    Host {
        answer,
        sent: RefCell::default(),
    }
}

fn answer(status: u16) -> Fetched {
    Fetched {
        status,
        headers: vec![
            ("etag".to_owned(), "\"v2\"".to_owned()),
            ("location".to_owned(), "https://other.test/".to_owned()),
        ],
        final_url: None,
        body: Vec::new(),
    }
}

/// INVARIANT: a write is sent once. Without an answer the result is an error, not an outcome.
#[test]
fn a_write_without_an_answer_is_an_error_and_is_not_sent_again() {
    let request = delete(NOTE, None).expect("a request");
    let lost = host(Err(FetchError::Timeout));
    let result = Client::new(&lost, Still).write(&request);
    assert!(matches!(
        result,
        Err(ReadError::Exchange {
            failure: FetchError::Timeout,
            ..
        })
    ));
    assert_eq!(lost.sent.take().len(), 1);

    // A redirect and a fault of the server are answers, and no redirect is followed.
    for status in [307, 503] {
        let host = host(Ok(answer(status)));
        let written = Client::new(&host, Still).write(&request);
        let written = written.expect("an answer");
        assert_eq!(written.outcome, Outcome::Other(status));
        assert_eq!(host.sent.take().len(), 1);
    }

    // The host followed a redirect to a page that has nothing to do with the write.
    let followed = host(Ok(Fetched {
        final_url: Some("https://other.test/login?token=t1".to_owned()),
        ..answer(200)
    }));
    let error = Client::new(&followed, Still).write(&request);
    let error = error.expect_err("another URL answered");
    assert!(matches!(&error, ReadError::Redirected { url, .. } if url == NOTE));
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("t1"), "{shown}");

    // The write was made, although the page that says so is too long to read.
    let long = host(Err(FetchError::TooLarge {
        limit: 1,
        response: Box::new(answer(200)),
    }));
    let written = Client::new(&long, Still).write(&request);
    let written = written.expect("an answer");
    assert_eq!(written.outcome, Outcome::Written);
    assert_eq!(written.response.header("etag"), Some("\"v2\""));
}

/// INVARIANT: the proof of a session names the method of the write that it authenticates.
#[test]
fn a_session_proves_the_method_of_each_write() {
    let host = host(Ok(answer(204)));
    let tokens = Tokens::read(true, r#"{"access_token":"a2","token_type":"DPoP"}"#);
    let key = P256ProofKey::from_scalar(&[1; 32]).expect("a key");
    let session = Session::new(&host, &tokens.expect("a token"), key, Still);
    let client = Client::new(session.allow(NOTE).expect("an origin"), Still);
    for request in [
        create(NOTE, TURTLE, Vec::new()),
        patch_request(NOTE, None, &patch(), "text/n3"),
        delete(NOTE, None),
    ] {
        let written = client.write(&request.expect("a request"));
        assert_eq!(written.expect("an answer").outcome, Outcome::Written);
    }
    let sent = host.sent.take();
    let methods: Vec<_> = sent.iter().map(|(method, _)| method.as_str()).collect();
    assert_eq!(methods, ["PUT", "PATCH", "DELETE"]);
    for (method, proof) in &sent {
        let proof = proof.as_deref().expect("a proof");
        let payload = proof.split('.').nth(1).expect("a payload").as_bytes();
        let mut text = vec![0; thin_rust_base64::decoded_url_len(payload).expect("base64url")];
        thin_rust_base64::decode_url_to_slice(payload, &mut text).expect("base64url");
        let text = String::from_utf8(text).expect("text");
        assert!(text.contains(&format!("\"htm\":\"{method}\"")), "{text}");
    }
}
