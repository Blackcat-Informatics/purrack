// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The replay under the two adapters of the exchange: `SERVICE` and `LOAD`.

use std::cell::RefCell;
use std::time::Duration;

use purrack_testkit::{Replay, Unmet};
use purrdf_core::{RdfDatasetBuilder, SparqlRequest};
use purrdf_sparql_eval::{
    CancellationFlag, GraphResolveRequest, GraphResolver as _, HttpExchange as _,
    HttpExchangeRequest, HttpFailure, HttpGraphResolver, HttpMethod, HttpOutcome,
    HttpRemoteQuerySource, LoadError, NativeSparqlEngine, QueryOptions, RemoteError,
    ServiceRequest, ServiceResolver as _,
};
use purrdf_xsd::temporal::datetime_epoch;

const FILE: &str = r#"{
  "exchanges": [
    {
      "request": {
        "method": "GET",
        "target": "https://cat.test/card",
        "headers": [["Accept", "text/turtle"]]
      },
      "response": {
        "status": 302,
        "headers": [["Location", "/moved"]]
      }
    },
    {
      "request": {
        "method": "GET",
        "target": "https://cat.test/moved",
        "headers": [["Accept", "text/turtle"]]
      },
      "response": {
        "status": 200,
        "headers": [["Content-Type", "text/turtle"]],
        "bodyHex": "3c3e2061203c3e202e",
        "finalUrl": "https://cat.test/final"
      }
    },
    {
      "request": {
        "method": "GET",
        "target": "https://cat.test/card",
        "headers": [["Accept", "text/turtle"]]
      },
      "transport": "the name does not resolve"
    }
  ]
}"#;
const CARD: &str = "https://cat.test/card";

fn get<'a>(target: &'a str, headers: &'a [(&'static str, &'a str)]) -> HttpExchangeRequest<'a> {
    HttpExchangeRequest {
        method: HttpMethod::Get,
        target,
        fixed_headers: headers,
        profile_headers: &[],
        body: b"",
        timeout: Duration::from_secs(1),
        stop: None,
    }
}

#[test]
fn load_follows_the_recorded_redirect_and_then_meets_the_failure() {
    let replay = Replay::from_json(FILE).expect("a file");
    let seen = RefCell::new(Vec::new());
    let decoder = |body: &[u8], media_type: &str, base: &str| {
        let call = (body.to_vec(), media_type.to_owned(), base.to_owned());
        seen.borrow_mut().push(call);
        RdfDatasetBuilder::new()
            .freeze()
            .map_err(|error| error.to_string())
    };
    let load = HttpGraphResolver::new(&replay, decoder, "text/turtle");
    let request = || GraphResolveRequest {
        iri: CARD,
        stop: None,
    };
    assert!(load.resolve(request()).is_ok());
    let expected = (
        b"<> a <> .".to_vec(),
        "text/turtle".to_owned(),
        "https://cat.test/final".to_owned(),
    );
    assert_eq!(*seen.borrow(), [expected]);
    // The second request for the same document gets the second answer.
    let error = load.resolve(request()).err();
    assert_eq!(
        error,
        Some(LoadError::Transport("the name does not resolve".to_owned()))
    );
    assert_eq!(replay.finish(), Ok(()));
}

#[test]
fn service_gets_the_recorded_rows_for_the_recorded_query_alone() {
    let file = |query: &str| {
        format!(
            r#"{{"exchanges": [{{
                "request": {{
                    "method": "POST",
                    "target": "https://cat.test/sparql",
                    "headers": [
                        ["content-type", "application/sparql-query"],
                        ["accept", "application/sparql-results+json"],
                        ["user-agent", "{}"]
                    ],
                    "body": "{query}"
                }},
                "response": {{
                    "status": 200,
                    "headers": [["Content-Type", "application/sparql-results+json"]],
                    "body": "{{\"head\":{{\"vars\":[\"n\"]}},\"results\":{{\"bindings\":[{{}},{{}}]}}}}"
                }}
            }}]}}"#,
            purrdf_sparql_eval::remote_http::DEFAULT_USER_AGENT
        )
    };
    let request = |silent| ServiceRequest {
        endpoint: "https://cat.test/sparql",
        query_text: "SELECT ?n {}",
        silent,
        stop: None,
        max_intermediate_cells: None,
    };
    let replay = Replay::from_json(&file("SELECT ?n {}")).expect("a file");
    let rows = HttpRemoteQuerySource::new(&replay).resolve(request(false));
    assert_eq!(rows.expect("rows").rows.len(), 2);
    assert_eq!(replay.finish(), Ok(()));

    // SILENT may hide the failure from the query, and the end still shows it.
    let replay = Replay::from_json(&file("SELECT ?other {}")).expect("a file");
    let rows = HttpRemoteQuerySource::new(&replay).resolve(request(true));
    assert!(matches!(rows, Err(RemoteError::HostFault { .. })));
    let unmet = replay.finish().expect_err("a difference");
    let sparql = "POST https://cat.test/sparql";
    let expected = Unmet {
        unrecorded: vec![format!(
            "{sparql}, which differs from the recorded {sparql} in its body"
        )],
        unused: vec![sparql.to_owned()],
    };
    assert_eq!(unmet, expected);

    // A whole query succeeds with SILENT and fails without it.
    let dataset = RdfDatasetBuilder::new().freeze().expect("a dataset");
    for (silent, succeeds) in [("SILENT", true), ("", false)] {
        let replay = Replay::from_json(&file("SELECT ?other {}")).expect("a file");
        let source = HttpRemoteQuerySource::new(&replay);
        // WebAssembly has no clock and no entropy for the engine to read.
        let now = datetime_epoch();
        let mut options = QueryOptions::EMPTY.with_now(&now).with_entropy_seed(0);
        options.remote = Some(&source);
        let query =
            format!("SELECT * {{ SERVICE {silent} <https://cat.test/sparql> {{ ?n ?p ?o }} }}");
        let request = SparqlRequest {
            query: &query,
            base_iri: None,
            substitutions: &[],
        };
        let engine = NativeSparqlEngine::new();
        let result = engine.query_with_options_view(&*dataset, request, &options);
        assert_eq!(result.is_ok(), succeeds);
        assert_eq!(replay.finish(), Err(expected.clone()));
    }
}

#[test]
fn a_request_that_differs_is_refused_without_its_header_values() {
    let accept = [("ACCEPT", "text/turtle")];
    let secret = [("accept", "text/turtle"), ("authorization", "s3cret")];
    for (request, part) in [
        (get("https://cat.test/other", &accept), Some("target")),
        (get(CARD, &secret), Some("headers")),
        (get(CARD, &[]), Some("headers")),
        (
            HttpExchangeRequest {
                method: HttpMethod::Post,
                ..get(CARD, &accept)
            },
            Some("method"),
        ),
        (
            HttpExchangeRequest {
                body: b"more",
                ..get(CARD, &accept)
            },
            Some("body"),
        ),
        (get(CARD, &accept), None),
    ] {
        let replay = Replay::from_json(FILE).expect("a file");
        let result = (&replay).exchange(request);
        let unmet = replay.finish().expect_err("requests that never came");
        if let Some(part) = part {
            let Err(HttpFailure::Fault(message)) = result else {
                unreachable!("{part} is not compared")
            };
            assert!(message.ends_with(&format!("in its {part}")), "{message}");
            assert!(!message.contains("s3cret"));
            assert_eq!((unmet.unrecorded.len(), unmet.unused.len()), (1, 3));
        } else {
            assert!(matches!(result, Ok(HttpOutcome::Response(_))));
            assert_eq!((unmet.unrecorded.len(), unmet.unused.len()), (0, 2));
        }
    }
}

#[test]
fn every_part_of_a_header_and_a_body_counts() {
    let file = r#"{"exchanges": [{
        "request": {
            "method": "POST",
            "target": "https://cat.test/card",
            "headers": [["accept", "a/b"], ["user-agent", "cat"], ["Authorization", "s3cret"]],
            "body": "one"
        },
        "response": {"status": 204}
    }]}"#;
    let accept = ("accept", "a/b");
    let agent = ("user-agent", "cat");
    let secret = |value: &str| [("authorization".to_owned(), value.to_owned())];
    let answered = |fixed: &[(&'static str, &str)], profile: &[(String, String)], body: &[u8]| {
        let replay = Replay::from_json(file).expect("a file");
        assert!(!format!("{replay:?}").contains("s3cret"));
        let request = HttpExchangeRequest {
            method: HttpMethod::Post,
            profile_headers: profile,
            body,
            ..get(CARD, fixed)
        };
        let result = (&replay).exchange(request);
        assert_eq!(result.is_ok(), replay.finish().is_ok());
        result.is_ok()
    };
    assert!(answered(&[accept, agent], &secret("s3cret"), b"one"));
    assert!(!answered(
        &[("accept", "a/c"), agent],
        &secret("s3cret"),
        b"one"
    ));
    assert!(!answered(&[agent, accept], &secret("s3cret"), b"one"));
    assert!(!answered(&[accept, agent], &secret("other!"), b"one"));
    assert!(!answered(&[accept, agent], &[], b"one"));
    assert!(!answered(&[accept, agent], &secret("s3cret"), b"two"));
}

/// The key of appendix A.3 of RFC 7515, and a proof of `GET` for it, signed in the form of
/// RFC 9449 section 4.2. Its signature is changed when `altered` is set.
#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn proof(alg: &str, y: [u8; 32], altered: bool) -> String {
    const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const D: [u8; 32] = [
        142, 155, 16, 158, 113, 144, 152, 191, 152, 4, 135, 223, 31, 93, 119, 233, 203, 41, 96,
        110, 190, 210, 38, 59, 95, 87, 194, 19, 223, 132, 244, 178,
    ];
    let encode = |bytes: &[u8]| {
        let mut out = vec![0; thin_rust_base64::encoded_url_len(bytes.len()).expect("a length")];
        thin_rust_base64::encode_url_to_slice(bytes, &mut out).expect("a text");
        String::from_utf8(out).expect("text")
    };
    let y = encode(&y);
    let header = format!(
        r#"{{"typ":"dpop+jwt","alg":"{alg}","jwk":{{"kty":"EC","crv":"P-256","x":"{X}","y":"{y}"}}}}"#
    );
    let payload = r#"{"htm":"GET","htu":"https://cat.test/card","iat":1}"#;
    let signed = format!(
        "{}.{}",
        encode(header.as_bytes()),
        encode(payload.as_bytes())
    );
    let key = thin_rust_ecdsa::p256::SigningKey::from_bytes(&D).expect("a key");
    let mut signature = key.sign(signed.as_bytes()).to_bytes();
    if altered {
        signature[40] ^= 1;
    }
    format!("{signed}.{}", encode(&signature))
}

/// The `y` of the point of appendix A.3 of RFC 7515.
#[expect(clippy::expect_used, reason = "a broken fixture must stop the test")]
fn y_bytes() -> [u8; 32] {
    let mut out = [0; 32];
    let text = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    thin_rust_base64::decode_url_to_slice(text.as_bytes(), &mut out).expect("a point");
    out
}

#[test]
fn a_proof_is_refused_unless_its_signature_holds_for_its_key() {
    let mut wrong = y_bytes();
    wrong[5] ^= 0x10;
    let valid = proof("ES256", y_bytes(), false);
    let altered = proof("ES256", y_bytes(), true);
    for (name, proofs, refused) in [
        ("the signature holds", vec![valid.clone()], None),
        (
            "the signature is altered",
            vec![altered.clone()],
            Some("a signature that does not hold"),
        ),
        (
            "the key is not on the curve",
            vec![proof("ES256", wrong, false)],
            Some("a key that is not on P-256"),
        ),
        (
            "the header names another algorithm",
            vec![proof("none", y_bytes(), false)],
            Some("a header that is not of an ES256 proof"),
        ),
        (
            "an altered proof follows a valid one",
            vec![valid, altered],
            Some("is not the only one"),
        ),
    ] {
        let replay = Replay::from_json(FILE).expect("a file");
        let headers: Vec<_> = proofs
            .iter()
            .map(|proof| ("DPoP", proof.as_str()))
            .collect();
        let result = (&replay).exchange(get(CARD, &headers));
        let message = match result {
            Err(HttpFailure::Fault(message)) => message,
            _ => String::new(),
        };
        match refused {
            Some(problem) => assert!(message.contains(problem), "{name}: {message}"),
            None => assert!(!message.contains("proof"), "{name}: {message}"),
        }
        let unmet = replay.finish().expect_err("no request was recorded");
        let reported = unmet
            .unrecorded
            .iter()
            .any(|request| request.contains("whose proof"));
        assert_eq!(reported, refused.is_some(), "{name}: {unmet:?}");
    }
}

#[test]
fn a_stop_signal_uses_up_no_exchange() {
    let replay = Replay::from_json(FILE).expect("a file");
    let stop = CancellationFlag::new();
    stop.cancel();
    let request = HttpExchangeRequest {
        stop: Some(&stop),
        ..get(CARD, &[("accept", "text/turtle")])
    };
    let result = (&replay).exchange(request);
    assert!(matches!(result, Err(HttpFailure::Governed(_))));
    let unmet = replay.finish().expect_err("requests that never came");
    assert_eq!((unmet.unrecorded.len(), unmet.unused.len()), (0, 3));
}

#[test]
fn a_file_with_a_mistake_is_refused() {
    let good = r#"{"method": "GET", "target": "https://cat.test/"}"#;
    let read = |exchange: &str| {
        let result = Replay::from_json(&format!(r#"{{"exchanges": [{exchange}]}}"#));
        result.err().map(|error| error.exchange)
    };
    assert_eq!(
        read(&format!(
            r#"{{"request": {good}, "response": {{"status": 204}}}}"#
        )),
        None
    );
    for exchange in [
        format!(r#"{{"request": {good}}}"#),
        format!(r#"{{"request": {good}, "response": {{"status": 204}}, "transport": "x"}}"#),
        format!(r#"{{"request": {good}, "response": {{"status": 0}}}}"#),
        format!(r#"{{"request": {good}, "response": {{"status": 200, "bodyHex": "abc"}}}}"#),
        format!(
            r#"{{"request": {good}, "response": {{"status": 200, "body": "", "bodyHex": ""}}}}"#
        ),
        format!(r#"{{"request": {good}, "response": {{"status": 200, "headers": [["a"]]}}}}"#),
        format!(r#"{{"request": {good}, "response": {{"status": 200, "header": []}}}}"#),
        r#"{"request": {"method": "GET"}, "transport": "x"}"#.to_owned(),
    ] {
        assert_eq!(read(&exchange), Some(Some(0)), "{exchange}");
    }
    // The second copy of a member would be lost.
    let twice = [
        r#"{"exchanges": [], "exchanges": []}"#.to_owned(),
        format!(
            r#"{{"exchanges": [{{"request": {good}, "response": {{"status": 200, "status": 401}}}}]}}"#
        ),
    ];
    let others = ["", "[]", "{}", r#"{"exchanges": {}}"#];
    for file in others.into_iter().chain(twice.iter().map(String::as_str)) {
        let error = Replay::from_json(file).expect_err("no file");
        assert_eq!(error.exchange, None);
    }
}
