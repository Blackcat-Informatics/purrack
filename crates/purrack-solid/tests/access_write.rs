// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Writes of access control documents, over recorded exchanges of a synthetic pod.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::{AclDocument, Authorization, Groups, Mode, Request};
use purrack_acl::{Error, Graph, RdfTerm};
use purrack_exchange::{Clock, Unavailable, UnixTime};
use purrack_solid::{AccessDocument, AccessTarget, AccessWriteError, Client};
use purrack_testkit::Replay;
use purrack_write::{Outcome, RequestError};

const POD: &str = "https://pod.test/";
const NOTE: &str = "https://pod.test/work/2026/note";
const NOTE_ACL: &str = "https://pod.test/work/2026/note.acl";
const ANA: &str = "https://ana.test/card#me";
const BO: &str = "https://bo.test/card#me";

/// A clock that stands still.
#[derive(Clone, Copy)]
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(0))
    }
}

fn with(file: &str, test: impl FnOnce(Client<&Replay, Still>)) {
    let replay = Replay::from_json(file).expect("exchanges");
    test(Client::new(&replay, Still));
    assert_eq!(replay.finish(), Ok(()));
}

fn target(client: &Client<&Replay, Still>, url: &str) -> AccessTarget {
    let target = client.access_target(url).expect("a read");
    target.expect("a link to a document")
}

/// An authorization for one agent over one resource.
fn rule(name: &str, resource: &str, agent: &str, modes: &[Mode]) -> Authorization {
    let mut rule = Authorization::new(RdfTerm::iri(name));
    rule.access_to.push(resource.to_owned());
    rule.agents.push(agent.to_owned());
    rule.modes = modes.iter().map(|mode| mode.iri().to_owned()).collect();
    rule
}

fn wac(rules: &[Authorization]) -> AccessDocument {
    let mut document = AclDocument::default();
    for rule in rules {
        document.insert(rule).expect("a complete rule");
    }
    AccessDocument::Wac(document)
}

const fn agent(webid: &str) -> Request<'_> {
    Request {
        agent: Some(webid),
        origin: None,
    }
}

#[test]
fn a_grant_for_one_agent_ends_inheritance_and_is_read_back_isomorphic() {
    with(include_str!("pod/access-grant.json"), |client| {
        // The rule stands two levels up and names a group, whose members are elsewhere.
        let inherited = client.wac_effective(NOTE, POD).expect("a document");
        assert_eq!(inherited.source(), "https://pod.test/work/");
        let mut groups = Groups::default();
        let unknown = inherited.evaluate(Mode::Read, agent(ANA), &groups);
        assert!(!unknown.granted);
        assert_eq!(unknown.missing_groups, ["https://pod.test/groups#team"]);
        let team = client.get("https://pod.test/groups").expect("the group");
        let team = Graph::from_turtle(team.body(), team.url()).expect("Turtle");
        groups.insert("https://pod.test/groups", team);
        assert!(inherited.evaluate(Mode::Read, agent(ANA), &groups).granted);
        assert!(!inherited.evaluate(Mode::Read, agent(BO), &groups).granted);

        let place = target(&client, NOTE);
        assert_eq!(place.url(), NOTE_ACL);
        assert!(place.control().is_none());
        let owner = format!("{NOTE_ACL}#owner");
        let grant = format!("{NOTE_ACL}#bo");
        let document = wac(&[
            rule(&owner, NOTE, ANA, &[Mode::Read, Mode::Control]),
            rule(&grant, NOTE, BO, &[Mode::Read]),
        ]);
        let made = client.write_access(&place, &document).expect("an answer");
        assert_eq!(made.outcome, Outcome::Written);
        // The document that the first write made is not overwritten.
        let again = client.write_access(&place, &document).expect("an answer");
        assert_eq!(again.outcome, Outcome::PreconditionFailed);

        let own = client.wac_effective(NOTE, POD).expect("a document");
        let AccessDocument::Wac(sent) = &document else {
            panic!("a WAC document");
        };
        assert!(
            own.document()
                .graph()
                .is_isomorphic(sent.graph(), 0)
                .expect("a comparison")
        );
        assert!(!own.is_inherited());
        let none = Groups::default();
        assert!(own.evaluate(Mode::Read, agent(BO), &none).granted);
        assert!(!own.evaluate(Mode::Write, agent(BO), &none).granted);
    });
}

/// INVARIANT: the client itself finds that a resource is a root, and sends no document that
/// leaves the storage without control. A document of another resource needs none.
#[test]
fn a_root_document_without_control_is_not_sent() {
    with(include_str!("pod/access-root.json"), |client| {
        for (url, root) in [
            ("https://pod.test/", "https://pod.test/"),
            // The server states the storage only for its own URL, without a query.
            ("https://pod.test/ana/?view=all", "https://pod.test/ana/"),
        ] {
            let place = target(&client, url);
            assert_eq!(place.resource(), root);
            let name = format!("{}#owner", place.url());
            let refused =
                client.write_access(&place, &wac(&[rule(&name, root, ANA, &[Mode::Read])]));
            let Err(AccessWriteError::Document { error, .. }) = refused else {
                panic!("a refusal, not {refused:?}");
            };
            assert!(matches!(*error, Error::NoControl { .. }));
        }
        let place = target(&client, "https://pod.test/ana/");
        let name = format!("{}#owner", place.url());
        let document = wac(&[rule(&name, "https://pod.test/ana/", ANA, &[Mode::Control])]);
        let written = client.write_access(&place, &document).expect("an answer");
        assert_eq!(written.outcome, Outcome::Written);

        let note = "https://pod.test/ana/note";
        let place = target(&client, note);
        let name = format!("{}#owner", place.url());
        let reader = wac(&[rule(&name, note, ANA, &[Mode::Read])]);
        let written = client.write_access(&place, &reader).expect("an answer");
        assert_eq!(written.outcome, Outcome::Written);

        // The malformed line can hide that this is a storage.
        let place = target(&client, "https://pod.test/garbled/");
        let refused = client.write_access(&place, &document);
        assert!(matches!(refused, Err(AccessWriteError::Root { .. })));
    });
}

#[test]
fn a_policy_document_is_replaced_only_in_its_language_and_version() {
    with(include_str!("pod/access-policy.json"), |client| {
        let photo = "https://pod.test/photo";
        let place = target(&client, photo);
        let current = place.control().expect("a document").document().clone();
        let AccessDocument::Acp(mut document) = current else {
            panic!("an ACP document");
        };
        let mut policy = document
            .view()
            .policy(&RdfTerm::iri("https://pod.test/photo.acr#read"))
            .expect("the policy");
        policy.name = RdfTerm::iri("https://pod.test/photo.acr#print");
        policy.allow = vec!["https://terms.test/Print".to_owned()];
        document.insert_policy(&policy).expect("a new name");
        let document = AccessDocument::Acp(document);
        let written = client.write_access(&place, &document).expect("an answer");
        assert_eq!(written.outcome, Outcome::Written);
        // The version that was read is gone now.
        let stale = client.write_access(&place, &document).expect("an answer");
        assert_eq!(stale.outcome, Outcome::PreconditionFailed);

        let other = wac(&[rule(
            "https://pod.test/photo.acr#a",
            photo,
            ANA,
            &[Mode::Read],
        )]);
        let refused = client.write_access(&place, &other);
        assert!(matches!(refused, Err(AccessWriteError::Language { .. })));
        let plain = target(&client, "https://pod.test/plain");
        let refused = client.write_access(&plain, &document);
        assert!(matches!(refused, Err(AccessWriteError::Language { .. })));

        let triple = b"<https://pod.test/a> <https://terms.test/p> <<( <a:s> <a:p> <a:o> )>> .";
        let triple = AcrDocument::from_turtle(triple, photo).expect("Turtle");
        let refused = client.write_access(&place, &AccessDocument::Acp(triple));
        assert!(
            matches!(refused, Err(AccessWriteError::Document { error, .. })
                if matches!(*error, Error::TripleTerm))
        );

        // Without a strong entity tag, a replacement could undo another change.
        let bare = target(&client, "https://pod.test/bare");
        let refused = client.write_access(&bare, &document);
        assert!(matches!(refused, Err(AccessWriteError::NoVersion { .. })));
        let weak = target(&client, "https://pod.test/weak");
        let refused = client.write_access(&weak, &document);
        assert!(matches!(
            refused,
            Err(AccessWriteError::Request(RequestError::EntityTag { .. }))
        ));
    });
}
