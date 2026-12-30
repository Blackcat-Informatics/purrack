// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Requests to a pod, built from synthetic inputs and checked before any is sent.

use purrack_write::{
    Method, Outcome, Patch, PatchError, RequestError, Section, Term, Triple, check_graph, create,
    create_container, delete, patch_request, replace,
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
