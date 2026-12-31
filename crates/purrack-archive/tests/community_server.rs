// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! An export and a restore on Community Solid Server 7.3.1, over the exchanges that they were
//! recorded with. The calls below made the recordings.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::AclDocument;
use purrack_archive::{
    Archive, Content, Existing, ExportOptions, Exported, Kind, RestoreOutcome, export, restore,
};
use purrack_exchange::{Clock, Fetch, Unavailable, UnixTime};
use purrack_solid::{AccessDocument, Client};
use purrack_testkit::Replay;
use purrack_write::{Outcome, create};
use purrdf_rdf::ir::{CanonicalizationControl, SearchPolicy};
use purrdf_rdf::{RdfQuad, RdfTerm, canonical_flat_nquads, flat_dataset_from_quads};

const SOURCE: &str = "https://pod.test/src/";
const COPY: &str = "https://pod.test/copy/";

/// A clock that stands still, so that no call reaches its deadline.
#[derive(Clone, Copy)]
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(0))
    }
}

fn canonical(quads: &[RdfQuad]) -> String {
    let dataset = flat_dataset_from_quads(quads).expect("a graph");
    let mut control = CanonicalizationControl::new(SearchPolicy::Finite(1_000), None);
    let document = canonical_flat_nquads(&dataset, &mut control).expect("a canonical form");
    document.nquads().to_owned()
}

fn is_description(archive: &Archive, url: &str) -> bool {
    let found = archive.observation(url).expect("an observation");
    let auxiliary = found.auxiliary.as_ref();
    auxiliary.is_some_and(|auxiliary| auxiliary.relation == "describedby")
}

/// The graph with the names that it has in the copy.
fn in_copy(quads: &[RdfQuad]) -> Vec<RdfQuad> {
    let name = |iri: &str| iri.replacen(SOURCE, COPY, 1);
    let term = |term: &RdfTerm| match term {
        RdfTerm::Iri(iri) => RdfTerm::iri(name(iri)),
        other => other.clone(),
    };
    let quads = quads.iter();
    let quads = quads.map(|q| RdfQuad::new(term(&q.subject), name(&q.predicate), term(&q.object)));
    quads.collect()
}

/// Fills a container, exports it twice, restores it beside itself, and exports the copy.
fn round_trip(fetch: impl Fetch, access: &str, document: impl Fn(&str, &str) -> AccessDocument) {
    let client = Client::new(fetch, Still);
    let note = "@prefix t: <https://terms.test/> .
        <> t:knows [ t:name \"Zoë\"@en ], [ t:name \"Zoë\"@fr ] ; t:in <files/> .";
    for (name, media_type, body) in [
        ("note", "text/turtle", note.as_bytes().to_vec()),
        ("files/one", "image/x-test", vec![0xFF, 0x00, 0xC3]),
    ] {
        let request = create(&format!("{SOURCE}{name}"), media_type, body).expect("a request");
        let written = client.write(&request).expect("an answer");
        assert_eq!(written.outcome, Outcome::Written);
    }
    for name in ["", "files/"] {
        let container = format!("{SOURCE}{name}");
        let target = client.access_target(&container).expect("an answer");
        let target = target.expect("a place");
        let document = document(target.url(), &container);
        let written = client.write_access(&target, &document).expect("an answer");
        assert_eq!(written.outcome, Outcome::Written);
    }

    let export = |root: &str, archive: &mut Vec<u8>, name: &str| -> Exported {
        let options = ExportOptions {
            export: name,
            agent: "https://agent.test/me",
            max_resources: 100,
        };
        export(&client, &Still, root, archive, &options).expect("an export")
    };
    let mut bytes = Vec::new();
    let first = export(SOURCE, &mut bytes, "urn:x:first");
    assert!(first.appended && first.complete && first.outside.is_empty());
    let second = export(SOURCE, &mut bytes, "urn:x:second");
    assert!(!second.appended && second.complete);

    let archive = Archive::read(&bytes).expect("an archive");
    let restored = restore(&client, &archive, COPY, Existing::Leave).expect("a restore");
    for one in &restored {
        // This server writes each description itself, and refuses to create one.
        let expected = if is_description(&archive, &one.resource) {
            matches!(one.outcome, RestoreOutcome::Refused(Outcome::Other(405)))
        } else {
            matches!(one.outcome, RestoreOutcome::Written)
        };
        assert!(expected, "{one:?}");
    }

    let mut bytes = Vec::new();
    assert!(export(COPY, &mut bytes, "urn:x:copy").complete);
    let copy = Archive::read(&bytes).expect("an archive");
    assert_eq!(copy.observations().count(), archive.observations().count());
    let access = ["", "files/"].map(|name| format!("{SOURCE}{name}{access}"));
    for url in &access {
        assert!(archive.observation(url).is_some(), "{url}");
    }
    for before in archive.observations() {
        let after = copy.observation(&before.resource.replacen(SOURCE, COPY, 1));
        let after = after.expect("the same resource");
        assert_eq!(after.kind, before.kind, "{}", after.resource);
        // The server writes the time of each change into these graphs.
        let is_dated = before.kind == Kind::Container || is_description(&archive, &before.resource);
        let is_same = match (&before.content, &after.content) {
            (Content::Bytes(before), Content::Bytes(after)) => after == before,
            (Content::Graph(before), Content::Graph(after)) => {
                is_dated || canonical(after) == canonical(&in_copy(before))
            }
            _ => false,
        };
        assert!(is_same, "{after:?}");
    }
}

fn web_access_control(url: &str, container: &str) -> AccessDocument {
    let text = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
        <#all> a acl:Authorization ; acl:agentClass <http://xmlns.com/foaf/0.1/Agent> ;
            acl:accessTo <{container}> ; acl:default <{container}> ;
            acl:mode acl:Read, acl:Write, acl:Control ."
    );
    let document = AclDocument::from_turtle(text.as_bytes(), url);
    AccessDocument::Wac(document.expect("a document"))
}

fn access_control_policy(url: &str, container: &str) -> AccessDocument {
    let text = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
        @prefix acp: <http://www.w3.org/ns/solid/acp#> .
        <#root> a acp:AccessControlResource ; acp:resource <{container}> ;
            acp:accessControl <#all> ; acp:memberAccessControl <#all> .
        <#all> a acp:AccessControl ; acp:apply [ a acp:Policy ;
            acp:allow acl:Read, acl:Write, acl:Control ;
            acp:anyOf [ a acp:Matcher ; acp:agent acp:PublicAgent ] ] ."
    );
    let document = AcrDocument::from_turtle(text.as_bytes(), url);
    AccessDocument::Acp(document.expect("a document"))
}

#[test]
fn a_container_with_web_access_control_is_exported_and_restored() {
    let recorded = include_str!("pod/community-server-wac.json");
    let replay = Replay::from_json(recorded).expect("exchanges");
    round_trip(&replay, ".acl", web_access_control);
    replay.finish().expect("each recorded request");
}

#[test]
fn a_container_with_access_control_policy_is_exported_and_restored() {
    let recorded = include_str!("pod/community-server-acp.json");
    let replay = Replay::from_json(recorded).expect("exchanges");
    round_trip(&replay, ".acr", access_control_policy);
    replay.finish().expect("each recorded request");
}
