// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records that a server gives about its own accounts, read as another server does.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_atproto::{Did, Handle};
use purrack_identity::{
    Answer, Endpoint, Identity, KemKey, Network, PublicKey, SigningKey, serve_document,
    serve_handle, txt_record,
};

const KEY: &str = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";
const NETWORK: Network = Network::Development;

fn did(text: &str) -> Did {
    Did::new(text).expect("a DID")
}

#[test]
fn a_handle_record_names_a_known_account_only() {
    let cat = did("did:web:cat.test");
    let tom = Handle::new("tom.test").expect("a handle");
    let serve = |host: &str, network| {
        serve_handle(host, network, |handle| {
            (*handle == tom).then(|| cat.clone())
        })
    };
    for host in ["tom.test", "Tom.Test", "tom.test:443"] {
        let body = serve(host, NETWORK).expect("a record");
        let answer = Answer::from_well_known(200, body.as_bytes());
        assert_eq!(answer, Answer::Did(cat.clone()));
    }
    assert_eq!(serve("tim.test", NETWORK), None);
    assert_eq!(serve("[::1]:443", NETWORK), None);
    // The public network does not admit this name, whatever the server holds.
    assert_eq!(serve("tom.test", Network::Public), None);
    let record = txt_record(&cat);
    assert_eq!(Answer::from_txt([record.as_str()]), Answer::Did(cat));
}

#[test]
fn a_served_document_reads_back_as_the_account() {
    let key: PublicKey = KEY.parse().expect("a key");
    let host = Endpoint::parse("https://pds.test", NETWORK).expect("an endpoint");
    let handle = Handle::new("tom.test").expect("a handle");
    for (name, id, kem) in [
        ("cat.test", "did:web:cat.test", KemKey::new(key).ok()),
        ("CAT.test:443", "did:web:cat.test", None),
        ("localhost:2583", "did:web:localhost%3A2583", None),
    ] {
        let identity = Identity::describe(did(id), &handle, SigningKey(key), kem, host.clone());
        let body = serve_document(name, NETWORK, |asked| {
            assert_eq!(asked.as_str(), id);
            Some(identity.clone())
        });
        let body = body.expect("a document");
        assert_eq!(
            Identity::from_document(&did(id), &body, NETWORK),
            Ok(identity.clone())
        );
        // An answer about another account is not given out.
        let wrong = serve_document("dog.test", NETWORK, |_| Some(identity.clone()));
        assert_eq!(wrong, None);
    }
    assert_eq!(serve_document("127.0.0.1", NETWORK, |_| None), None);
}
