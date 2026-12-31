// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Requests to a pod, built from synthetic inputs and checked before any is sent.

use purrack_exchange::Verb;
use purrack_write::loss::{
    SOLID_PATCH, SOURCE, TRIPLE_TERM_REFUSED, refusal_ledger, solid_profile,
};
use purrack_write::{
    Format, GraphFormat, Outcome, Patch, PatchError, Precondition, RequestError, Section, Term,
    Triple, check_graph, choose_graph_format, choose_patch_format, create, create_container,
    create_in_container, delete, patch_request, post_graph, put_graph, replace,
};
use purrdf_core::loss::{LossProfile, check_ledger_sound_in};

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
fn a_create_is_guarded_and_status_412_is_a_precondition_failure() {
    let request = create(TARGET, "text/turtle", b"<a> <b> <c>.".to_vec()).expect("a request");
    assert_eq!(request.method, Verb::Put);
    assert!(request.headers.contains(&("if-none-match", "*".to_owned())));
    assert_eq!(Outcome::from_status(412), Outcome::PreconditionFailed);
}

#[test]
fn an_update_with_a_weak_or_unquoted_tag_is_refused_before_it_is_built() {
    // A weak tag, a list of tags, a value with a quote, a line break or a space, and a bare
    // or unclosed value. Each would change which version an update requires.
    for etag in [
        "W/\"v1\"",
        "v1",
        "\"",
        "\"v1\", \"v2\"",
        "\"v1\", W/\"v2\"",
        "\"a\"b\"",
        "\"a b\"",
        "\"a\r\nx-evil: 1\"",
    ] {
        let refused = replace(TARGET, etag, "text/turtle", Vec::new());
        assert!(
            matches!(refused, Err(RequestError::EntityTag { .. })),
            "{etag}"
        );
    }
    let strong = replace(TARGET, "\"v1\"", "text/turtle", Vec::new()).expect("a request");
    assert!(strong.headers.contains(&("if-match", "\"v1\"".to_owned())));
}

#[test]
fn two_invalid_patches_are_refused_and_the_valid_neighbour_is_built() {
    let mut blank = valid();
    blank.inserts.push(triple(
        Term::Blank("x".into()),
        "https://terms.test/p",
        iri("https://terms.test/o"),
    ));
    assert_eq!(
        patch_request(TARGET, None, &blank, "text/n3"),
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
        patch_request(TARGET, None, &unbound, "text/n3"),
        Err(RequestError::Patch(PatchError::UnboundVariable {
            name: "free".to_owned(),
        }))
    );

    let sent = patch_request(TARGET, Some("\"v1\""), &valid(), "text/n3").expect("the valid patch");
    assert_eq!(sent.method, Verb::Patch);
    assert!(
        sent.headers
            .contains(&("content-type", "text/n3".to_owned()))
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
    for target in [
        "https://pod.test/cat/notes",
        "https://pod.test/cat/notes#/",
        "https://pod.test/cat/notes?v=/",
    ] {
        let encode = |_: GraphFormat, _: &[Triple]| Ok(Vec::new());
        for refused in [
            create_container(target),
            create_in_container(target, "text/turtle", Vec::new()),
            post_graph(target, GraphFormat::Turtle, &[], encode),
        ] {
            assert!(
                matches!(refused, Err(RequestError::ContainerPath { .. })),
                "{target}"
            );
        }
    }
    assert!(create_container("https://pod.test/cat/notes/?v=1").is_ok());
    let container = create_container("https://pod.test/cat/notes/").expect("a container");
    assert_eq!(container.body, None);
    assert!(
        container
            .headers
            .contains(&("if-none-match", "*".to_owned()))
    );
    assert!(
        container
            .headers
            .iter()
            .all(|(name, _)| *name != "content-type"),
        "a bodyless container creation carries no Content-Type"
    );
}

#[test]
fn a_delete_has_no_body_and_statuses_409_and_422_are_typed() {
    let deleted = delete(TARGET, None).expect("a request");
    assert_eq!(deleted.method, Verb::Delete);
    assert_eq!(deleted.body, None);
    assert!(
        deleted
            .headers
            .iter()
            .all(|(name, _)| *name != "content-type"),
        "a bodyless delete carries no Content-Type"
    );
    assert_eq!(Outcome::from_status(409), Outcome::Conflict);
    assert_eq!(Outcome::from_status(422), Outcome::Unprocessable);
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

#[test]
fn a_triple_term_refusal_is_a_loss_that_only_the_extended_profile_accepts() {
    let profile = solid_profile().expect("the Solid pair extends the builtin profile");
    let ledger =
        refusal_ledger(Format::N3Patch, &PatchError::TripleTerm).expect("a triple term is a loss");
    assert!(check_ledger_sound_in(&profile, &ledger, SOURCE, SOLID_PATCH).is_ok());
    assert!(
        check_ledger_sound_in(&LossProfile::builtin(), &ledger, SOURCE, SOLID_PATCH).is_err(),
        "the builtin profile does not register the Solid pair"
    );
    assert!(
        ledger
            .render_json_in(&profile)
            .contains(TRIPLE_TERM_REFUSED),
        "the rendered loss names its code"
    );
    assert!(
        profile
            .codes_for("turtle", "jsonld")
            .any(|code| code == "rdf12-star-jsonld-rejected"),
        "the builtin Turtle pair keeps its code"
    );
    assert!(
        refusal_ledger(
            Format::N3Patch,
            &PatchError::BlankNode {
                section: Section::Inserts,
                label: "b".to_owned(),
            }
        )
        .is_none(),
        "a syntax refusal records no loss"
    );
}

#[test]
fn a_reifier_with_a_triple_term_is_refused_and_its_neighbour_without_one_is_written() {
    let rdf_reifies = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";
    let statement = triple(
        iri("https://a.test/s"),
        "https://a.test/p",
        iri("https://a.test/o"),
    );
    let reifier = triple(
        iri("https://a.test/r"),
        rdf_reifies,
        Term::Triple(Box::new(statement)),
    );
    let neighbour = triple(
        iri("https://a.test/r"),
        rdf_reifies,
        iri("https://a.test/o2"),
    );
    assert_eq!(
        check_graph(std::slice::from_ref(&reifier)),
        Err(PatchError::TripleTerm)
    );
    assert_eq!(check_graph(std::slice::from_ref(&neighbour)), Ok(()));

    let mut refused = valid();
    refused.inserts.push(reifier);
    let error = refused
        .to_n3()
        .expect_err("a patch with a reifier's triple term is refused");
    assert_eq!(error, PatchError::TripleTerm);
    assert!(refusal_ledger(Format::N3Patch, &error).is_some());

    let mut permitted = valid();
    permitted.inserts.push(neighbour);
    assert!(permitted.to_n3().is_ok(), "the neighbour is written");
}

#[test]
fn a_patch_subject_that_n3_cannot_name_is_refused_before_anything_is_written() {
    let mut literal = valid();
    literal.subject = Term::Literal("\"patch\"".to_owned());
    assert_eq!(
        literal.to_n3(),
        Err(PatchError::Subject { kind: "a literal" })
    );

    let mut variable = valid();
    variable.subject = Term::Variable("p".to_owned());
    assert_eq!(
        variable.to_n3(),
        Err(PatchError::Subject { kind: "a variable" })
    );

    let mut nested = valid();
    nested.subject = Term::Triple(Box::new(triple(
        iri(TARGET),
        "https://terms.test/p",
        iri("https://a.test/o"),
    )));
    let error = nested
        .to_n3()
        .expect_err("a triple-term subject is refused");
    assert_eq!(error, PatchError::TripleTerm);
    assert!(
        refusal_ledger(Format::N3Patch, &error).is_some(),
        "a triple-term subject is recorded as a loss"
    );
}

#[test]
fn a_resource_is_created_by_post_in_a_container_and_the_recorded_exchange_is_the_one_sent() {
    let container = "https://pod.test/cat/notes/";
    let body = b"<#a> <https://a.test/p> <https://a.test/o>.".to_vec();
    let sent = create_in_container(container, "text/turtle", body.clone()).expect("a POST");
    assert_eq!(sent.method.as_str(), "POST");
    assert_eq!(sent.target, container);
    assert_eq!(
        sent.headers,
        vec![("content-type", "text/turtle".to_owned())]
    );
    assert_eq!(sent.body, Some(body));
    assert_eq!(Outcome::from_status(201), Outcome::Written);
    assert!(matches!(
        create_in_container("https://pod.test/cat/notes", "text/turtle", Vec::new()),
        Err(RequestError::ContainerPath { .. })
    ));
}

#[test]
fn the_patch_format_comes_from_accept_patch_and_a_refused_patch_carries_its_loss() {
    let sent = patch_request(TARGET, None, &valid(), "text/turtle, text/n3;q=0.5")
        .expect("the server accepts N3 Patch");
    assert_eq!(
        sent.headers.first(),
        Some(&("content-type", "text/n3".to_owned()))
    );
    assert!(matches!(
        patch_request(TARGET, None, &valid(), "text/turtle"),
        Err(RequestError::PatchFormat { .. })
    ));
    assert!(
        matches!(
            patch_request(TARGET, None, &valid(), "text/n3;q=0"),
            Err(RequestError::PatchFormat { .. })
        ),
        "a zero quality refuses the format"
    );

    let mut refused = valid();
    refused.inserts.push(triple(
        iri(TARGET),
        "https://terms.test/p",
        Term::Triple(Box::new(triple(
            iri(TARGET),
            "https://terms.test/q",
            iri("https://a.test/o"),
        ))),
    ));
    let error =
        patch_request(TARGET, None, &refused, "text/n3").expect_err("a triple term is refused");
    let ledger = error.loss().expect("the refusal is a loss");
    let profile = solid_profile().expect("the Solid pair extends the builtin profile");
    assert!(check_ledger_sound_in(&profile, &ledger, SOURCE, SOLID_PATCH).is_ok());
    assert!(
        ledger
            .render_json_in(&profile)
            .contains(TRIPLE_TERM_REFUSED),
        "the loss reaches the caller with its code"
    );
}

const CONTAINER: &str = "https://pod.test/cat/notes/";
const REIFIER: &str = "https://a.test/r";
const RDF_REIFIES: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";

/// A recorded exchange with a synthetic server: each request that is sent is kept in order, and
/// the status given for it is the answer.
#[derive(Default)]
struct Recorded {
    sent: Vec<purrack_write::WriteRequest>,
}

impl Recorded {
    fn send(&mut self, request: purrack_write::WriteRequest, status: u16) -> Outcome {
        self.sent.push(request);
        Outcome::from_status(status)
    }
}

fn reifier_with_triple_term() -> Triple {
    triple(
        iri(REIFIER),
        RDF_REIFIES,
        Term::Triple(Box::new(triple(
            iri(TARGET),
            "https://a.test/p",
            iri("https://a.test/o"),
        ))),
    )
}

#[test]
fn an_accepted_graph_is_built_as_recorded_and_its_response_is_mapped() {
    let mut exchange = Recorded::default();
    let plain = triple(iri(REIFIER), "https://a.test/p", iri("https://a.test/o"));
    let body = b"<https://a.test/r> <https://a.test/p> <https://a.test/o>.".to_vec();
    let request = put_graph(
        TARGET,
        GraphFormat::Turtle,
        Precondition::CreateOnly,
        std::slice::from_ref(&plain),
        |_, _| Ok(body.clone()),
    )
    .expect("a plain graph is accepted");
    assert_eq!(exchange.send(request, 201), Outcome::Written);
    assert_eq!(
        exchange.sent,
        vec![purrack_write::WriteRequest {
            method: Verb::Put,
            target: TARGET.to_owned(),
            headers: vec![
                ("content-type", "text/turtle".to_owned()),
                ("if-none-match", "*".to_owned()),
            ],
            body: Some(body),
        }]
    );
}

#[test]
fn a_graph_with_a_triple_term_is_refused_for_turtle_and_json_ld_before_any_request_exists() {
    let graph = vec![reifier_with_triple_term()];
    let profile = solid_profile().expect("the Solid pairs extend the builtin profile");
    let encoded = std::cell::Cell::new(false);
    for format in [GraphFormat::Turtle, GraphFormat::JsonLd] {
        let error = put_graph(TARGET, format, Precondition::CreateOnly, &graph, |_, _| {
            encoded.set(true);
            Ok(Vec::new())
        })
        .expect_err("a triple term cannot be written in this format");
        assert_eq!(error, RequestError::Graph { format });
        let ledger = error.loss().expect("the refusal is a loss");
        assert!(
            check_ledger_sound_in(
                &profile,
                &ledger,
                SOURCE,
                purrack_write::loss::target(Format::from(format))
            )
            .is_ok()
        );
        assert!(
            ledger
                .render_json_in(&profile)
                .contains(purrack_write::loss::code(Format::from(format)))
        );
        assert!(
            post_graph(CONTAINER, format, &graph, |_, _| {
                encoded.set(true);
                Ok(Vec::new())
            })
            .is_err(),
            "a POST is refused the same way"
        );
    }
    assert!(
        !encoded.get(),
        "the encoder runs only on triples that pass the check"
    );
}

#[test]
fn the_graph_format_comes_from_accept_put_and_accept_post() {
    assert_eq!(choose_graph_format("text/turtle"), Ok(GraphFormat::Turtle));
    assert_eq!(
        choose_graph_format("application/ld+json, text/turtle;q=0.4"),
        Ok(GraphFormat::Turtle),
        "Turtle is preferred when the server names both"
    );
    assert_eq!(
        choose_graph_format("application/ld+json"),
        Ok(GraphFormat::JsonLd)
    );
    assert!(matches!(
        choose_graph_format("application/ld+json;q=0"),
        Err(RequestError::GraphFormat { .. })
    ));
    assert!(matches!(
        choose_graph_format("text/n3"),
        Err(RequestError::GraphFormat { .. })
    ));

    let chosen = choose_graph_format("application/ld+json").expect("JSON-LD");
    let posted = post_graph(CONTAINER, chosen, &[], |_, _| Ok(Vec::new())).expect("a POST");
    assert_eq!(posted.method.as_str(), "POST");
    assert_eq!(
        posted.headers.first(),
        Some(&("content-type", "application/ld+json".to_owned()))
    );
}

#[test]
fn a_zero_byte_representation_still_carries_its_media_type() {
    let created = put_graph(
        TARGET,
        GraphFormat::Turtle,
        Precondition::CreateOnly,
        &[],
        |_, _| Ok(Vec::new()),
    )
    .expect("an empty graph");
    assert_eq!(
        created.headers.first(),
        Some(&("content-type", "text/turtle".to_owned()))
    );
    assert_eq!(created.body, Some(Vec::new()));
}

#[test]
fn a_neighbouring_reification_without_a_triple_term_removes_its_assertion_from_the_sent_patch() {
    let assertion = triple(iri(REIFIER), RDF_REIFIES, iri("https://a.test/o2"));
    let mut neighbour = valid();
    neighbour.deletes.push(assertion);
    let mut exchange = Recorded::default();
    let request = patch_request(TARGET, Some("\"v1\""), &neighbour, "text/n3")
        .expect("the valid neighbour is written");
    assert_eq!(exchange.send(request, 204), Outcome::Written);

    let sent = exchange.sent.first().expect("one request was sent");
    let text = std::str::from_utf8(sent.body.as_deref().expect("a body")).expect("N3 is text");
    let deletes = text
        .lines()
        .find(|line| line.trim_start().starts_with("solid:deletes"))
        .expect("the patch has a deletes section");
    assert!(
        deletes.contains(&format!("<{REIFIER}> <{RDF_REIFIES}> <https://a.test/o2>.")),
        "the sent patch deletes the reification: {text}"
    );
}

#[test]
fn the_body_of_an_accepted_neighbour_is_the_one_the_caller_encodes_from_the_checked_triples() {
    let neighbour = triple(iri(REIFIER), RDF_REIFIES, iri("https://a.test/o2"));
    let mut exchange = Recorded::default();
    // The caller's encoder: N-Triples lines for IRI-only triples, written from the same slice.
    let request = put_graph(
        TARGET,
        GraphFormat::Turtle,
        Precondition::CreateOnly,
        std::slice::from_ref(&neighbour),
        |format, triples| {
            assert_eq!(
                format,
                GraphFormat::Turtle,
                "the selected format reaches the encoder"
            );
            let mut text = String::new();
            for triple in triples {
                let (Term::Iri(s), Term::Iri(p), Term::Iri(o)) =
                    (&triple.subject, &triple.predicate, &triple.object)
                else {
                    return Err("only IRI triples are encoded here".to_owned());
                };
                let line = format!("<{s}> <{p}> <{o}> .\n");
                text.push_str(&line);
            }
            Ok(text.into_bytes())
        },
    )
    .expect("the neighbour is accepted");
    assert_eq!(exchange.send(request, 201), Outcome::Written);
    assert_eq!(
        exchange.sent[0].body.as_deref(),
        Some(format!("<{REIFIER}> <{RDF_REIFIES}> <https://a.test/o2> .\n").as_bytes())
    );
}

#[test]
fn a_prefix_cannot_change_the_iri_that_is_written() {
    let bound_twice = Patch {
        prefixes: vec![
            ("n".to_owned(), "https://n.test/".to_owned()),
            ("n".to_owned(), "https://other.test/".to_owned()),
        ],
        ..valid()
    };
    assert!(matches!(
        bound_twice.to_n3(),
        Err(PatchError::Prefix { .. })
    ));
    // The empty name is valid, and so is a repeat of the same namespace.
    let solid = "http://www.w3.org/ns/solid/terms#";
    let repeated = Patch {
        prefixes: vec![
            (String::new(), "https://terms.test/".to_owned()),
            (String::new(), "https://terms.test/".to_owned()),
            ("solid".to_owned(), solid.to_owned()),
        ],
        ..valid()
    };
    let written = repeated.to_n3().expect("valid prefixes");
    assert_eq!(
        written.matches("@prefix : <https://terms.test/>.").count(),
        1
    );
    assert_eq!(written.matches("@prefix solid:").count(), 1);
    assert!(written.contains(" :status "), "{written}");
    for (name, namespace) in [
        ("n m", "https://n.test/"),
        ("n", "https://n.test/> bad <"),
        ("solid", "https://n.test/"),
    ] {
        let refused = Patch {
            prefixes: vec![(name.to_owned(), namespace.to_owned())],
            ..valid()
        };
        assert!(matches!(refused.check(), Err(PatchError::Prefix { .. })));
    }

    let hyphen = Patch {
        conditions: vec![triple(
            iri("https://n.test/-x"),
            "https://terms.test/status",
            Term::Variable("s".into()),
        )],
        prefixes: vec![("n".to_owned(), "https://n.test/".to_owned())],
        ..valid()
    };
    let written = hyphen.to_n3().expect("a patch with a valid IRI");
    assert!(written.contains("<https://n.test/-x>"), "{written}");
    assert!(!written.contains("n:-x"), "{written}");
}

#[test]
fn a_triple_term_is_reported_before_a_fault_in_an_earlier_triple() {
    let mut patch = valid();
    let quoted = triple(iri(TARGET), "https://terms.test/status", iri(TARGET));
    patch.conditions.insert(
        0,
        triple(iri("https://bad iri"), "https://terms.test/p", iri(TARGET)),
    );
    assert!(matches!(patch.check(), Err(PatchError::Iri { .. })));
    patch.deletes.push(triple(
        iri(TARGET),
        "https://terms.test/p",
        Term::Triple(Box::new(quoted)),
    ));
    assert_eq!(patch.check(), Err(PatchError::TripleTerm));
    let graph = [patch.conditions, patch.deletes].concat();
    assert_eq!(check_graph(&graph), Err(PatchError::TripleTerm));
}

#[test]
fn the_most_specific_media_range_decides_the_graph_format() {
    for (field, expected) in [
        ("*/*", Some(GraphFormat::Turtle)),
        ("text/*;q=0.5", Some(GraphFormat::Turtle)),
        ("application/*", Some(GraphFormat::JsonLd)),
        ("text/turtle;q=0, */*", Some(GraphFormat::JsonLd)),
        ("*/*;q=0, application/ld+json", Some(GraphFormat::JsonLd)),
        ("text/turtle, text/turtle;q=0", None),
        ("*/*;q=0", None),
        ("image/*", None),
        // A quoted comma or semicolon does not start another range or parameter.
        (r#"image/png;x="a,text/turtle;b""#, None),
        (r#"text/turtle;x="a;q=0""#, Some(GraphFormat::Turtle)),
        // A field that is not a list of media ranges accepts nothing.
        (r#"text/turtle, image/png;x="a"#, None),
    ] {
        assert_eq!(choose_graph_format(field).ok(), expected, "{field}");
    }
    // `Accept-Patch` has no ranges.
    assert!(choose_patch_format("*/*").is_err());
}

#[test]
fn a_relative_namespace_is_not_joined_to_a_local_name() {
    for (namespace, object) in [
        ("", "b"),
        (".", ".b"),
        ("https://n.test/..", "https://n.test/..b"),
    ] {
        let mut patch = valid();
        patch.prefixes = vec![("n".to_owned(), namespace.to_owned())];
        patch.inserts = vec![triple(iri(TARGET), "https://terms.test/p", iri(object))];
        let written = patch.to_n3().expect("a valid patch");
        assert!(written.contains(&format!("<{object}>")), "{written}");
    }
}

#[test]
fn term_text_must_be_one_term_of_its_kind() {
    let check = |object: Term| {
        let mut patch = valid();
        patch.conditions = vec![triple(iri(TARGET), "https://terms.test/p", object)];
        patch.inserts.clear();
        patch.deletes.clear();
        patch.check()
    };
    for text in [
        "\"\"",
        "'a'",
        "\"a \\\" b\"",
        "\"\\u00e9\"",
        "\"\"\"a\n\"b\" \"\"\"",
        "\"a\"@en-CA",
        "\"1\"^^<https://t.test/n>",
        "true",
        "-1",
        "+.5",
        "1.5E-3",
        "1.E3",
    ] {
        assert_eq!(check(Term::Literal(text.to_owned())), Ok(()), "{text}");
    }
    for text in [
        "",
        "_:b",
        "?v",
        "<https://t.test/n>",
        "\"a",
        "\"a\" . <b> <c> \"d\"",
        "\"a\nb\"",
        "\"\\q\"",
        "\"\\u12\"",
        "\"\\uD800\"",
        "\"\\UFFFFFFFF\"",
        ".",
        ".E3",
        "\"a\"@",
        "\"a\"^^<b> <c>",
        "1.",
        "1e",
        "- 1",
    ] {
        let refused = check(Term::Literal(text.to_owned()));
        assert!(matches!(refused, Err(PatchError::Text { .. })), "{text}");
    }
    for term in [
        Term::Blank("0a".to_owned()),
        Term::Blank("a\u{301}".to_owned()),
        Term::Variable("é1".to_owned()),
    ] {
        assert_eq!(check(term), Ok(()));
    }
    for term in [
        Term::Blank("a b".to_owned()),
        Term::Blank(String::new()),
        Term::Variable("a. ?b".to_owned()),
        Term::Variable("0".to_owned()),
        Term::Variable("a²".to_owned()),
        Term::Blank("ª".to_owned()),
    ] {
        assert!(matches!(check(term), Err(PatchError::Text { .. })));
    }
}

#[test]
fn a_media_type_can_have_valid_parameters() {
    for value in [
        "text/plain;charset=utf-8",
        "text/plain;",
        "text/plain; ; charset=utf-8",
        "text/plain ; charset=utf-8",
        "text/plain; charset=\"utf-8\"; note=\"a;\\\"b\"",
    ] {
        let request = create(TARGET, value, Vec::new()).expect(value);
        let sent = ("content-type", value.to_owned());
        assert!(request.headers.contains(&sent));
    }
    for value in [
        "text",
        "*/*",
        "text/*",
        "text/plain; charset",
        "text/plain; a=\"b",
        "text/plain; a=b c",
        "text/plain; a=\"b\r\nx-evil: 1\"",
        "text/plain; a=b\r\nx-evil: 1",
        "text/plain ",
    ] {
        let refused = create(TARGET, value, Vec::new());
        assert!(
            matches!(refused, Err(RequestError::MediaType { .. })),
            "{value}"
        );
    }
}

#[test]
fn a_graph_with_an_unwritable_iri_names_the_graph() {
    let graph = [triple(
        iri("https://bad iri"),
        "https://terms.test/p",
        iri(TARGET),
    )];
    let refused = post_graph(
        CONTAINER,
        GraphFormat::Turtle,
        &graph,
        |_, _| Ok(Vec::new()),
    );
    let error = refused.expect_err("a bad IRI");
    assert!(matches!(
        error,
        RequestError::GraphTerm(PatchError::Iri { .. })
    ));
    assert!(error.to_string().starts_with("the graph is refused"));
}

#[test]
fn a_term_in_a_position_that_rdf_does_not_allow_is_refused() {
    let literal = || Term::Literal("\"a\"".to_owned());
    let mut predicate = valid();
    predicate.inserts = vec![Triple {
        subject: iri(TARGET),
        predicate: literal(),
        object: iri(TARGET),
    }];
    let mut subject = valid();
    subject.deletes = vec![triple(literal(), "https://terms.test/p", iri(TARGET))];
    for (patch, position) in [(predicate, "predicate"), (subject, "subject")] {
        assert_eq!(patch.to_n3(), Err(PatchError::Position { position }));
    }
}
