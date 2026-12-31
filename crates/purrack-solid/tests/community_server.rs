// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Writes to Community Solid Server 7.3.1, over the exchanges that it was recorded with. The
//! calls below made the recordings.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::AclDocument;
use purrack_exchange::{Clock, Fetch, Unavailable, UnixTime};
use purrack_solid::{AccessDocument, Client};
use purrack_testkit::Replay;
use purrack_write::{
    GraphFormat, Outcome, Patch, Precondition, RequestError, Term, Triple, WriteRequest, create,
    create_container, delete, patch_request, put_graph, replace,
};

const NOTES: &str = "https://pod.test/notes/";
const NOTE: &str = "https://pod.test/notes/a";
const BOX: &str = "https://pod.test/box/";
const TURTLE: &str = "text/turtle";

/// A clock that stands still, so that no call reaches its deadline.
#[derive(Clone, Copy)]
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(0))
    }
}

/// Creates, replaces, patches and deletes a resource, and tries what the server refuses.
fn writes(fetch: impl Fetch) {
    let client = Client::new(fetch, Still);
    let send = |request: Result<WriteRequest, RequestError>| {
        let written = client.write(&request.expect("a request"));
        let written = written.expect("an answer");
        (written.outcome, written.response.status())
    };
    let tag = |url| {
        let read = client.get(url).expect("a resource");
        read.header("etag").expect("an entity tag").to_owned()
    };
    let body = |state: &str| format!("<> <https://terms.test/status> \"{state}\" .").into_bytes();
    let iri = |text: &str| Term::Iri(text.to_owned());

    let new = || create(NOTE, TURTLE, body("new"));
    assert_eq!(send(new()), (Outcome::Written, 201));
    assert_eq!(send(new()), (Outcome::PreconditionFailed, 412));
    let stale = replace(NOTE, "\"v0\"", TURTLE, body("stale"));
    assert_eq!(send(stale), (Outcome::PreconditionFailed, 412));
    let current = replace(NOTE, &tag(NOTE), TURTLE, body("open"));
    // This server answers 205 for each change of a resource that exists.
    assert_eq!(send(current), (Outcome::Written, 205));

    let status = |object| Triple {
        subject: iri(NOTE),
        predicate: iri("https://terms.test/status"),
        object,
    };
    let old = || status(Term::Variable("s".to_owned()));
    let patch = Patch {
        conditions: vec![old()],
        deletes: vec![old()],
        inserts: vec![status(Term::Literal("\"done\"".to_owned()))],
        ..Patch::default()
    };
    let read = client.get(NOTE).expect("the note");
    let formats = read.header("accept-patch").expect("patch formats");
    let patched = send(patch_request(NOTE, read.header("etag"), &patch, formats));
    assert_eq!(patched, (Outcome::Written, 205));
    let read = client.get(NOTE).expect("the note");
    let text = String::from_utf8_lossy(read.body());
    assert!(text.contains("\"done\"") && !text.contains("\"open\""));
    // The note is no longer open, so the condition of this patch does not hold.
    let open = || status(Term::Literal("\"open\"".to_owned()));
    let late = Patch {
        conditions: vec![open()],
        deletes: vec![open()],
        ..Patch::default()
    };
    let late = send(patch_request(NOTE, None, &late, formats));
    assert_eq!(late, (Outcome::Conflict, 409));

    assert_eq!(send(delete(NOTES, None)), (Outcome::Conflict, 409));
    let deleted = send(delete(NOTE, Some(&tag(NOTE))));
    assert_eq!(deleted, (Outcome::Written, 205));
    assert_eq!(send(delete(NOTES, None)), (Outcome::Written, 205));

    assert_eq!(send(create_container(BOX)), (Outcome::Written, 201));
    // This server refuses to create a container twice with 409 and not with 412.
    assert_eq!(send(create_container(BOX)), (Outcome::Conflict, 409));
    let member = Triple {
        subject: iri(BOX),
        predicate: iri("http://www.w3.org/ns/ldp#contains"),
        object: iri("https://pod.test/box/x"),
    };
    let listing = put_graph(
        BOX,
        GraphFormat::Turtle,
        Precondition::Match(&tag(BOX)),
        &[member],
        |_, _| Ok(b"<> <http://www.w3.org/ns/ldp#contains> <x> .".to_vec()),
    );
    assert_eq!(send(listing), (Outcome::Conflict, 409));
}

/// Writes the first access control document of a container, reads it back and replaces it.
fn access(fetch: impl Fetch, parse: impl Fn(&str) -> AccessDocument) {
    let client = Client::new(fetch, Still);
    let made = create_container(BOX).expect("a request");
    let made = client.write(&made).expect("an answer");
    assert_eq!(made.outcome, Outcome::Written);
    let target = client.access_target(BOX).expect("an answer");
    let target = target.expect("a place");
    assert!(target.control().is_none());
    let document = parse(target.url());
    let written = client.write_access(&target, &document).expect("an answer");
    assert_eq!(written.outcome, Outcome::Written);

    let target = client.access_target(BOX).expect("an answer");
    let target = target.expect("a place");
    let read = target.control().expect("a document").document();
    let same = match (read, &document) {
        (AccessDocument::Wac(read), AccessDocument::Wac(sent)) => {
            read.graph().is_isomorphic(sent.graph(), 1_000).ok()
        }
        (AccessDocument::Acp(read), AccessDocument::Acp(sent)) => {
            read.graph().is_isomorphic(sent.graph(), 1_000).ok()
        }
        _ => None,
    };
    assert_eq!(same, Some(true), "{read:?}");
    let written = client.write_access(&target, &document).expect("an answer");
    assert_eq!(written.outcome, Outcome::Written);
}

fn web_access_control(url: &str) -> AccessDocument {
    let text = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
        <#all> a acl:Authorization ; acl:agentClass <http://xmlns.com/foaf/0.1/Agent> ;
            acl:accessTo <./> ; acl:default <./> ; acl:mode acl:Read, acl:Write, acl:Control .";
    let document = AclDocument::from_turtle(text.as_bytes(), url);
    AccessDocument::Wac(document.expect("a document"))
}

fn access_control_policy(url: &str) -> AccessDocument {
    let text = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
        @prefix acp: <http://www.w3.org/ns/solid/acp#> .
        <#root> a acp:AccessControlResource ; acp:resource <./> ;
            acp:accessControl <#all> ; acp:memberAccessControl <#all> .
        <#all> a acp:AccessControl ; acp:apply [ a acp:Policy ;
            acp:allow acl:Read, acl:Write, acl:Control ;
            acp:anyOf [ a acp:Matcher ; acp:agent acp:PublicAgent ] ] .";
    let document = AcrDocument::from_turtle(text.as_bytes(), url);
    AccessDocument::Acp(document.expect("a document"))
}

#[test]
fn the_server_gives_the_outcome_of_each_write() {
    let recorded = include_str!("pod/write-community-server.json");
    let replay = Replay::from_json(recorded).expect("exchanges");
    writes(&replay);
    replay.finish().expect("each recorded request");
}

#[test]
fn the_server_gives_back_the_web_access_control_that_it_was_sent() {
    let recorded = include_str!("pod/access-write-community-server-wac.json");
    let replay = Replay::from_json(recorded).expect("exchanges");
    access(&replay, web_access_control);
    replay.finish().expect("each recorded request");
}

#[test]
fn the_server_gives_back_the_access_control_policy_that_it_was_sent() {
    let recorded = include_str!("pod/access-write-community-server-acp.json");
    let replay = Replay::from_json(recorded).expect("exchanges");
    access(&replay, access_control_policy);
    replay.finish().expect("each recorded request");
}
