// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Requests to a pod, built from synthetic inputs and checked before any is sent.

use purrack_write::{
    Method, Outcome, Patch, PatchError, RequestError, Section, Term, Triple, check_graph,
    choose_patch_format, create, create_container, delete, patch_request, replace,
};

const TARGET: &str = "https://pod.test/cat/notes/a";

fn iri(text: &str) -> Term {
    Term::Iri(text.to_owned())
}

fn triple(subject: Term, predicate: &str, object: Term) -> Triple {
    Triple {
        subject,
        predicate: iri(predicate),
        object,
    }
}

fn valid() -> Patch {
    Patch {
        conditions: vec![triple(
            iri(TARGET),
            "https://terms.test/status",
            Term::Variable("s".into()),
        )],
        inserts: vec![triple(
            iri(TARGET),
            "https://terms.test/status",
            Term::Literal("\"done\"".into()),
        )],
        deletes: vec![triple(
            iri(TARGET),
            "https://terms.test/status",
            Term::Variable("s".into()),
        )],
        ..Patch::default()
    }
}

#[test]
fn a_create_is_guarded_and_a_repeat_is_a_typed_precondition_failure() {
    let request = create(TARGET, "text/turtle", b"<a> <b> <c>.".to_vec()).expect("a request");
    assert_eq!(request.method, Method::Put);
    assert!(
        request
            .headers
            .contains(&("if-none-match".to_owned(), "*".to_owned()))
    );
    assert_eq!(Outcome::from_status(412), Outcome::PreconditionFailed);
}

#[test]
fn an_update_with_a_weak_or_unquoted_tag_is_refused_before_it_is_built() {
    for etag in ["W/\"v1\"", "v1", "\""] {
        let refused = replace(TARGET, etag, "text/turtle", Vec::new());
        assert!(
            matches!(refused, Err(RequestError::EntityTag { .. })),
            "{etag}"
        );
    }
    let strong = replace(TARGET, "\"v1\"", "text/turtle", Vec::new()).expect("a request");
    assert!(
        strong
            .headers
            .contains(&("if-match".to_owned(), "\"v1\"".to_owned()))
    );
}

#[test]
fn two_invalid_patches_are_refused_and_the_valid_neighbour_is_sent() {
    let mut blank = valid();
    blank.inserts.push(triple(
        Term::Blank("x".into()),
        "https://terms.test/p",
        iri("https://terms.test/o"),
    ));
    assert_eq!(
        patch_request(TARGET, None, &blank),
        Err(RequestError::Patch(PatchError::BlankNode {
            section: Section::Inserts,
            label: "x".to_owned(),
        }))
    );

    let mut unbound = valid();
    unbound.deletes.push(triple(
        iri(TARGET),
        "https://terms.test/p",
        Term::Variable("free".into()),
    ));
    assert_eq!(
        patch_request(TARGET, None, &unbound),
        Err(RequestError::Patch(PatchError::UnboundVariable {
            name: "free".to_owned(),
        }))
    );

    let sent = patch_request(TARGET, Some("\"v1\""), &valid()).expect("the valid patch");
    assert_eq!(sent.method, Method::Patch);
    assert!(
        sent.headers
            .contains(&("content-type".to_owned(), "text/n3".to_owned()))
    );
    assert!(
        sent.body
            .is_some_and(|body| body.starts_with(b"@prefix solid:"))
    );
}

#[test]
fn a_graph_with_a_triple_term_is_refused_and_the_same_graph_without_it_is_accepted() {
    let inner = triple(
        iri("https://a.test/s"),
        "https://a.test/p",
        iri("https://a.test/o"),
    );
    let reifier = triple(
        Term::Triple(Box::new(inner)),
        "https://a.test/says",
        iri("https://a.test/o2"),
    );
    let plain = triple(
        iri("https://a.test/s"),
        "https://a.test/p",
        iri("https://a.test/o"),
    );
    assert_eq!(
        check_graph(&[plain.clone(), reifier]),
        Err(PatchError::TripleTerm)
    );
    assert_eq!(check_graph(&[plain]), Ok(()));

    let mut with_term = valid();
    with_term.inserts.push(triple(
        Term::Triple(Box::new(triple(
            iri("https://a.test/s"),
            "https://a.test/p",
            iri("https://a.test/o"),
        ))),
        "https://a.test/says",
        iri("https://a.test/o2"),
    ));
    assert_eq!(with_term.to_n3(), Err(PatchError::TripleTerm));
}

#[test]
fn a_container_is_created_only_at_a_path_that_ends_in_a_slash() {
    let refused = create_container("https://pod.test/cat/notes");
    assert!(matches!(refused, Err(RequestError::ContainerPath { .. })));
    let container = create_container("https://pod.test/cat/notes/").expect("a container");
    assert_eq!(container.body, None);
    assert!(
        container
            .headers
            .contains(&("if-none-match".to_owned(), "*".to_owned()))
    );
}

#[test]
fn a_delete_of_a_non_empty_container_is_a_typed_conflict_and_a_bad_media_type_is_refused() {
    assert_eq!(
        delete(TARGET, None).expect("a request").method,
        Method::Delete
    );
    assert_eq!(Outcome::from_status(409), Outcome::Conflict);
    assert_eq!(Outcome::from_status(422), Outcome::Unprocessable);
    assert!(matches!(
        create(TARGET, "text", Vec::new()),
        Err(RequestError::MediaType { .. })
    ));
}

/// The example patch of Solid Protocol §5.3.1, as published, without the line feed after its
/// final period.
const EXAMPLE: &str = "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
@prefix ex: <http://www.example.org/terms#>.

_:rename a solid:InsertDeletePatch;
  solid:where   { ?person ex:familyName \"Garcia\". };
  solid:inserts { ?person ex:givenName \"Alex\". };
  solid:deletes { ?person ex:givenName \"Claudia\". }.";

#[test]
fn the_example_patch_of_the_protocol_is_written_byte_for_byte() {
    let ex = "http://www.example.org/terms#";
    let on = |name: &str| Term::Iri(format!("{ex}{name}"));
    let person = || Term::Variable("person".to_owned());
    let patch = Patch {
        subject: Term::Blank("rename".to_owned()),
        prefixes: vec![("ex".to_owned(), ex.to_owned())],
        conditions: vec![Triple {
            subject: person(),
            predicate: on("familyName"),
            object: Term::Literal("\"Garcia\"".to_owned()),
        }],
        inserts: vec![Triple {
            subject: person(),
            predicate: on("givenName"),
            object: Term::Literal("\"Alex\"".to_owned()),
        }],
        deletes: vec![Triple {
            subject: person(),
            predicate: on("givenName"),
            object: Term::Literal("\"Claudia\"".to_owned()),
        }],
    };
    assert_eq!(patch.to_n3().expect("the example"), EXAMPLE);
}

#[test]
fn the_patch_format_is_taken_from_the_servers_accept_patch_field() {
    assert_eq!(
        choose_patch_format("application/sparql-update, text/N3; charset=utf-8"),
        Ok("text/n3")
    );
    assert!(matches!(
        choose_patch_format("application/sparql-update"),
        Err(RequestError::PatchFormat { .. })
    ));
}
