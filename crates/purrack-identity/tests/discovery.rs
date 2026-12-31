// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The answers that a host sends to requests that discover its accounts.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_atproto::{Did, Handle};
use purrack_identity::{
    DiscoveryRequest, DiscoveryResponse, Endpoint, HttpMethod, Identity, Network, PublicKey,
    SigningKey, serve_discovery, serve_txt, txt_record,
};

const KEY: &str = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";
const HANDLE_PATH: &str = "/.well-known/atproto-did";
const DOCUMENT_PATH: &str = "/.well-known/did.json";

fn cat() -> Did {
    Did::new("did:web:cat.test").expect("a DID")
}

fn account(handle: &Handle) -> Option<Did> {
    (handle.as_str() == "cat.test").then(cat)
}

fn identity(did: &Did) -> Option<Identity> {
    let key: PublicKey = KEY.parse().expect("a key");
    let host = Endpoint::parse("https://pds.test", Network::Development).expect("an endpoint");
    let handle = Handle::new("cat.test").expect("a handle");
    (*did == cat()).then(|| Identity::describe(cat(), &handle, SigningKey(key), None, host.clone()))
}

fn ask(method: HttpMethod, path: &str, host: &str, network: Network) -> DiscoveryResponse {
    let request = DiscoveryRequest { method, path, host };
    serve_discovery(&request, network, account, identity)
}

fn get(path: &str, host: &str) -> DiscoveryResponse {
    ask(HttpMethod::Get, path, host, Network::Development)
}

/// The status, the content type, the body and the field `Allow`.
fn parts(response: &DiscoveryResponse) -> (u16, Option<&str>, &str, Option<&str>) {
    (
        response.status,
        response.content_type,
        &response.body,
        response.allow,
    )
}

const NOT_FOUND: (u16, Option<&str>, &str, Option<&str>) = (404, None, "", None);

#[test]
fn the_handle_route_answers_the_did() {
    let response = get(HANDLE_PATH, "Cat.Test:443");
    let expected = (200, Some("text/plain"), "did:web:cat.test", None);
    assert_eq!(parts(&response), expected);
}

#[test]
fn the_document_route_answers_the_document() {
    let response = get(DOCUMENT_PATH, "cat.test");
    let document = identity(&cat()).expect("an account").to_document();
    let expected = (200, Some("application/did+ld+json"), &*document, None);
    assert_eq!(parts(&response), expected);
}

#[test]
fn an_account_that_is_not_served_is_not_found() {
    for path in [HANDLE_PATH, DOCUMENT_PATH] {
        assert_eq!(parts(&get(path, "tom.test")), NOT_FOUND, "{path}");
    }
}

#[test]
fn a_host_that_the_network_does_not_admit_is_not_found() {
    for path in [HANDLE_PATH, DOCUMENT_PATH] {
        let response = ask(HttpMethod::Get, path, "cat.test", Network::Public);
        assert_eq!(parts(&response), NOT_FOUND, "{path}");
    }
}

#[test]
fn another_method_is_not_allowed_on_a_route() {
    for path in [HANDLE_PATH, DOCUMENT_PATH] {
        let response = ask(HttpMethod::Other, path, "cat.test", Network::Development);
        assert_eq!(parts(&response), (405, None, "", Some("GET")), "{path}");
    }
}

#[test]
fn an_unknown_path_is_not_found_by_any_method() {
    for method in [HttpMethod::Get, HttpMethod::Other] {
        let response = ask(
            method,
            "/.well-known/other",
            "cat.test",
            Network::Development,
        );
        assert_eq!(parts(&response), NOT_FOUND, "{method:?}");
    }
}

#[test]
fn the_txt_record_of_an_account_names_its_did() {
    let serve = |name, network| serve_txt(name, network, account);
    for name in ["_atproto.cat.test", "_ATProto.Cat.Test."] {
        let record = serve(name, Network::Development);
        assert_eq!(record, Some(txt_record(&cat())), "{name}");
    }
    for name in ["_atproto.tom.test", "cat.test", "_other.cat.test"] {
        assert_eq!(serve(name, Network::Development), None, "{name}");
    }
    assert_eq!(serve("_atproto.cat.test", Network::Public), None);
}
