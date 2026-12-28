// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Accounts, their keys, their handles and their hosts.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_atproto::{Did, Handle};
use purrack_identity::{
    Answer, Confirmation, Curve, Discovery, DocumentError, Endpoint, Identity, Lookup, Method,
    MethodError, Network, PublicKey, SigningKey, WriteRefusal,
};
use purrdf_lex::json;

const ACCOUNT: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const OTHER: &str = "did:plc:yk4dd2qkboz2yv6tpubpc6co";
const P256: &str = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";
const K256: &str = "zQ3shqwJEJyMBsBXCWyCBpUBMqxcon9oHB7mCvx4sSpMdLJwc";

fn did(text: &str) -> Did {
    Did::new(text).expect("a DID")
}

fn handle(text: &str) -> Handle {
    Handle::new(text).expect("a handle")
}

fn endpoint(text: &str) -> Endpoint {
    Endpoint::parse(text, Network::Public).expect("an endpoint")
}

fn key(text: &str) -> SigningKey {
    SigningKey(PublicKey::from_multikey(text).expect("a key"))
}

fn method(id: &str, kind: &str, controller: &str, key: &str) -> String {
    format!(
        r#"{{"id":"{id}","type":"{kind}","controller":"{controller}","publicKeyMultibase":"{key}"}}"#
    )
}

/// A document of `ACCOUNT` with these items in its three arrays.
fn document(names: &str, methods: &[String], services: &str) -> Identity {
    let methods = methods.join(",");
    let text = format!(
        r#"{{"@context":["https://www.w3.org/ns/did/v1"],"id":"{ACCOUNT}","alsoKnownAs":[{names}],
            "verificationMethod":[{methods}],"service":[{services}]}}"#
    );
    Identity::from_document(&did(ACCOUNT), &text, Network::Public).expect("a document")
}

fn service(url: &str) -> String {
    format!(
        r##"{{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"{url}"}}"##
    )
}

#[test]
fn legacy_and_multikey_forms_name_the_same_key() {
    let text = include_str!("interop/crypto/signature-fixtures.json");
    let cases = json::read(text).expect("JSON cases");
    let cases = cases.as_array().expect("an array");
    assert_ne!(cases.len(), 0);
    for case in cases {
        let field = |name| {
            let value = case.as_object().and_then(|case| case.get(name));
            value.and_then(json::Value::as_str).expect("a text")
        };
        let curve = match field("algorithm") {
            "ES256" => Curve::P256,
            _ => Curve::K256,
        };
        let key = PublicKey::from_did_key(field("publicKeyDid")).expect("a did:key");
        assert_eq!(key.curve(), curve);
        assert_eq!(key.to_did_key(), field("publicKeyDid"));
        let legacy = PublicKey::from_legacy(curve, field("publicKeyMultibase"));
        assert_eq!(legacy, Ok(key));
    }

    // The uncompressed example of the DID specification.
    let legacy = PublicKey::from_legacy(
        Curve::K256,
        "zQYEBzXeuTM9UR3rfvNag6L3RNAs5pQZyYPsomTsgQhsxLdEgCrPTLgFna8yqCnxPpNT7DBk6Ym3dgPKNu86vt9GR",
    );
    let current = PublicKey::from_multikey("zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF");
    assert_eq!(legacy, current);
}

#[test]
fn other_texts_are_no_keys() {
    let digits = P256.trim_start_matches('z');
    let long = "z".repeat(100_000);
    for text in [
        "",
        "z",
        digits,
        P256.trim_end_matches('o'),
        &format!("z1{digits}"),
        &P256.replace('b', "0"),
        // An Ed25519 key.
        "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        &long,
    ] {
        assert!(PublicKey::from_multikey(text).is_err(), "{text:.60}");
    }
}

#[test]
fn a_method_says_where_the_document_is() {
    let directory = endpoint("https://plc.directory");
    let url = |text, network| {
        let did = did(text);
        Method::of(&did, network).map(|method| method.document_url(&did, &directory))
    };
    let plc = format!("https://plc.directory/{ACCOUNT}");
    let web = "https://user.cat.com/.well-known/did.json".to_owned();
    assert_eq!(url(ACCOUNT, Network::Public), Ok(plc));
    assert_eq!(url("did:web:user.cat.com", Network::Public), Ok(web));
    assert_eq!(
        url("did:key:abc", Network::Public),
        Err(MethodError::Unsupported)
    );
    for wrong in [
        "did:plc:ewvi7nxzyoun6zhxrhs64oi",
        "did:plc:ewvi7nxzyoun6zhxrhs64oi1",
        "did:plc:EWVI7nxzyoun6zhxrhs64oiz",
        "did:web:cat.com:path",
        "did:web:cat.com%3A8080",
        "did:web:Cat.com",
        "did:web:10.0.0.1",
        "did:web:cat.arpa",
        "did:web:cat.test",
        "did:web:localhost",
    ] {
        assert_eq!(
            url(wrong, Network::Public),
            Err(MethodError::Invalid),
            "{wrong}"
        );
    }
    let local = "http://localhost:8080/.well-known/did.json".to_owned();
    assert_eq!(
        url("did:web:localhost%3A8080", Network::Development),
        Ok(local)
    );
    assert_eq!(
        url("did:web:cat.test%3A8080", Network::Development),
        Err(MethodError::Invalid)
    );
}

#[test]
fn an_endpoint_is_an_admitted_server_alone() {
    assert_eq!(
        endpoint("HTTPS://PDS.cat.com:443/"),
        endpoint("https://pds.cat.com")
    );
    assert_eq!(
        endpoint("https://pds.cat.com:8443").to_string(),
        "https://pds.cat.com:8443"
    );
    for text in [
        "http://pds.cat.com",
        "https://pds.cat.com/xrpc",
        "https://pds.cat.com//",
        "https://pds.cat.com?a",
        "https://pds.cat.com#a",
        "https://user@pds.cat.com",
        "https://pds.cat.com:",
        "https://pds.cat.com:0",
        "https://pds.cat.com:+443",
        "https://pds.cat.com:65536",
        "https://127.0.0.1",
        "https://[::1]",
        "https://localhost",
        "https://pds.internal",
        "https://pds.test",
        "pds.cat.com",
    ] {
        assert!(Endpoint::parse(text, Network::Public).is_err(), "{text}");
    }
    let local = Endpoint::parse("http://localhost:2583", Network::Development);
    assert_eq!(local.map(|local| local.port()), Ok(2583));
}

#[test]
fn a_document_gives_the_first_valid_entry_of_each_role() {
    let full = |fragment: &str| format!("{ACCOUNT}{fragment}");
    let account = document(
        r#"7,"https://cat.com","at://cat.com/path","at://Tom.Cat.com","at://second.cat.com""#,
        &[
            method(&format!("{OTHER}#atproto"), "Multikey", ACCOUNT, P256),
            method("#atproto", "Multikey", OTHER, P256),
            method("#atproto", "Unknown", ACCOUNT, P256),
            method(&full("#atproto_kem"), "Multikey", ACCOUNT, K256),
            method(&full("#atproto"), "Multikey", ACCOUNT, K256),
            method("#atproto", "Multikey", ACCOUNT, P256),
            method("#atproto_kem", "Multikey", ACCOUNT, P256),
        ],
        &format!(
            r##"{{"id":"#atproto_pds","type":"Other","serviceEndpoint":"https://a.cat.com"}},{},{}"##,
            service("https://pds.cat.com"),
            service("https://later.cat.com")
        ),
    );
    assert_eq!(account.claimed_handle(), Some(&handle("tom.cat.com")));
    assert_eq!(account.signing_key(), Some(&key(K256)));
    let kem = account.kem_key().map(|key| key.public_key().to_string());
    assert_eq!(kem.as_deref(), Some(P256));
    assert_eq!(account.host(), Some(&endpoint("https://pds.cat.com")));

    // The first entry for the host holds, so a later one does not replace it.
    let services = [service("https://10.0.0.1"), service("https://pds.cat.com")].join(",");
    assert_eq!(document("", &[], &services).host(), None);
}

#[test]
fn a_document_must_describe_the_did_asked_for() {
    let read = |text: &str| Identity::from_document(&did(ACCOUNT), text, Network::Public);
    let other = format!(r#"{{"id":"{OTHER}"}}"#);
    let twice = format!(r#"{{"id":"{OTHER}","id":"{ACCOUNT}"}}"#);
    let long = format!(r#"{{"id":"{ACCOUNT}"}}{}"#, " ".repeat(64 * 1024));
    let deep = format!(
        r#"{{"id":"{ACCOUNT}","a":{}{}}}"#,
        "[".repeat(40),
        "]".repeat(40)
    );
    assert_eq!(read(&other), Err(DocumentError::OtherDid));
    assert_eq!(read("{}"), Err(DocumentError::OtherDid));
    assert_eq!(read(&twice), Err(DocumentError::Json));
    assert_eq!(read(&deep), Err(DocumentError::Json));
    assert_eq!(read("[]"), Err(DocumentError::Json));
    assert_eq!(read(&long), Err(DocumentError::TooLong));
    let bare = read(&format!(r#"{{"id":"{ACCOUNT}","service":{{}}}}"#)).expect("a document");
    assert_eq!((bare.host(), bare.signing_key()), (None, None));
}

#[test]
fn discovery_reads_records_and_responses() {
    let found = Answer::Did(did(ACCOUNT));
    let mine = format!("did={ACCOUNT}");
    let other = format!("did={OTHER}");
    assert_eq!(
        Answer::from_txt(["v=spf1", "did=wrong", &mine, &mine]),
        found
    );
    assert_eq!(Answer::from_txt(["v=spf1", ACCOUNT]), Answer::Absent);
    assert_eq!(Answer::from_txt([&*mine, &other, &mine]), Answer::Ambiguous);

    let body = format!(" {ACCOUNT}\r\n");
    assert_eq!(Answer::from_well_known(200, body.as_bytes()), found);
    assert_eq!(Answer::from_well_known(200, b"<html>"), Answer::Absent);
    assert_eq!(
        Answer::from_well_known(404, body.as_bytes()),
        Answer::Absent
    );
    assert_eq!(
        Answer::from_well_known(503, body.as_bytes()),
        Answer::Unavailable
    );

    for status in [302, 403, 429] {
        let answer = Answer::from_well_known(status, body.as_bytes());
        assert_eq!(answer, Answer::Unavailable, "{status}");
    }

    let lookup = |text: &str| Lookup::new(&handle(text), Network::Public);
    for reserved in [
        "metadata.google.internal",
        "printer.LOCAL",
        "handle.invalid",
        "a.test",
    ] {
        assert_eq!(lookup(reserved), None, "{reserved}");
    }
    let name = |text: &str| lookup(text).expect("a lookup").dns_name();
    let fits = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(48)
    );
    assert_eq!(fits.len(), 244);
    assert!(name(&fits).is_some());
    assert_eq!(name(&fits.replace(".com", "d.com")), None);
}

#[test]
fn a_handle_and_a_did_must_name_each_other() {
    use Answer::{Absent, Ambiguous, Unavailable};

    let account = document(r#""at://tom.cat.com""#, &[], "");
    let mine = || Answer::Did(did(ACCOUNT));
    let other = || Answer::Did(did(OTHER));
    let confirm = |dns, https| {
        let handle = handle("TOM.cat.com");
        account.confirm(&Discovery { handle, dns, https }, Network::Public)
    };
    let confirmed = Confirmation::Confirmed(handle("tom.cat.com"));
    let reassigned = Confirmation::Reassigned(did(OTHER));
    for (dns, https, expected) in [
        (mine(), Absent, &confirmed),
        (mine(), other(), &confirmed),
        (Absent, mine(), &confirmed),
        (Unavailable, mine(), &confirmed),
        (other(), mine(), &reassigned),
        (Absent, other(), &reassigned),
        (Ambiguous, mine(), &Confirmation::Ambiguous),
        (Absent, Absent, &Confirmation::Absent),
        (Absent, Unavailable, &Confirmation::Unresolved),
        (Unavailable, Absent, &Confirmation::Unresolved),
    ] {
        assert_eq!(
            confirm(dns.clone(), https.clone()),
            *expected,
            "{dns:?} {https:?}"
        );
    }
    assert_eq!(confirmed.api_handle(), "tom.cat.com");
    assert_eq!(reassigned.api_handle(), "handle.invalid");

    let elsewhere = Discovery {
        handle: handle("cat.com"),
        dns: mine(),
        https: other(),
    };
    assert!(elsewhere.is_contradictory());
    assert_eq!(
        account.confirm(&elsewhere, Network::Public),
        Confirmation::Unresolved
    );
    let unclaimed = document("", &[], "");
    assert_eq!(
        unclaimed.confirm(&elsewhere, Network::Public),
        Confirmation::Unclaimed
    );
    let reserved = document(r#""at://handle.invalid""#, &[], "");
    assert_eq!(
        reserved.confirm(&elsewhere, Network::Public),
        Confirmation::Reserved
    );
}

#[test]
fn a_move_or_a_new_key_ends_the_right_to_write() {
    let (old, new) = (
        endpoint("https://old.cat.com"),
        endpoint("https://new.cat.com"),
    );
    let at = |host: &str, key: &str| {
        document(
            "",
            &[method("#atproto", "Multikey", ACCOUNT, key)],
            &service(host),
        )
    };
    let before = at("https://old.cat.com", K256);
    assert_eq!(before.check_writer(&old, &key(K256)), Ok(()));

    let moved = at("https://new.cat.com", P256);
    assert_eq!(moved.did(), before.did());
    assert_eq!(
        moved.check_writer(&old, &key(K256)),
        Err(WriteRefusal::OtherHost(new.clone()))
    );
    assert_eq!(
        moved.check_writer(&new, &key(K256)),
        Err(WriteRefusal::OtherSigningKey(key(P256)))
    );
    assert_eq!(moved.check_writer(&new, &key(P256)), Ok(()));

    let keyless = document("", &[], &service("https://new.cat.com"));
    assert_eq!(
        keyless.check_writer(&new, &key(P256)),
        Err(WriteRefusal::NoSigningKey)
    );
    let homeless = document("", &[], "");
    assert_eq!(
        homeless.check_writer(&new, &key(P256)),
        Err(WriteRefusal::NoHost)
    );
}
