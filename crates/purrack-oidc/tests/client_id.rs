// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The Client ID Document of an application: its exact text, and the values that are refused.

use purrack_oidc::{ClientIdentity, DocumentError, client_id_document};

const ID: &str = "https://app.test/id";

fn identity() -> ClientIdentity<'static> {
    ClientIdentity {
        name: "Example app",
        redirect_uris: &["https://app.test/back"],
        client_uri: Some("https://app.test/"),
        logo_uri: None,
        scopes: &["openid", "webid", "offline_access"],
    }
}

#[test]
fn the_document_is_the_json_ld_of_the_specification() {
    let text = client_id_document(ID, ID, &identity()).expect("a document");
    assert_eq!(
        text,
        r#"{"@context":["https://www.w3.org/ns/solid/oidc-context.jsonld"],"client_id":"https://app.test/id","client_name":"Example app","redirect_uris":["https://app.test/back"],"client_uri":"https://app.test/","scope":"openid webid offline_access","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}"#
    );
}

#[test]
fn a_document_without_offline_access_names_no_refresh_grant() {
    let mut identity = identity();
    identity.scopes = &["openid", "webid"];
    let text = client_id_document(ID, ID, &identity).expect("a document");
    assert!(text.contains(r#""scope":"openid webid","grant_types":["authorization_code"],"#));
}

#[test]
fn a_document_served_at_another_address_than_its_identifier_is_refused() {
    let served = client_id_document(ID, "https://app.test/other", &identity());
    assert_eq!(served, Err(DocumentError::NotServedAt));
}

#[test]
fn each_value_that_a_provider_cannot_use_is_refused() {
    let address = |part| Err(DocumentError::Address { part });
    let with = |change: fn(&mut ClientIdentity<'static>)| {
        let mut identity = identity();
        change(&mut identity);
        client_id_document(ID, ID, &identity)
    };
    assert_eq!(
        client_id_document("http://app.test/id", "http://app.test/id", &identity()),
        address("client identifier")
    );
    assert_eq!(
        with(|i| i.redirect_uris = &["http://app.test/back"]),
        address("redirect URI")
    );
    assert_eq!(
        with(|i| i.redirect_uris = &["https://app.test/back#top"]),
        address("redirect URI")
    );
    assert_eq!(
        with(|i| i.client_uri = Some("http://app.test/")),
        address("client URI")
    );
    assert_eq!(
        with(|i| i.logo_uri = Some("/logo.png")),
        address("logo URI")
    );
    assert_eq!(
        with(|i| i.redirect_uris = &[]),
        Err(DocumentError::NoRedirect)
    );
    assert_eq!(with(|i| i.scopes = &["openid"]), Err(DocumentError::Scope));
    assert_eq!(
        with(|i| i.scopes = &["openid", "webid", "a b"]),
        Err(DocumentError::Scope)
    );
    assert_eq!(with(|i| i.name = ""), Err(DocumentError::Name));
}
