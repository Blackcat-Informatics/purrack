// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The life of one synthetic account, from recorded responses.
//!
//! `tools/identity_fixture.py` writes the record with an encoder and ECDSA of
//! its own. This crate has no ECDSA, so the record also names the key, the
//! message and the signature that belong together.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use std::fmt::Write as _;

use purrack_atproto::{Cid, Codec, Did, Handle};
use purrack_identity::{
    Account, AccountStatus, Answer, Confirmation, Discovery, Endpoint, History, Identity, Network,
    PublicKey, WriteRefusal,
};
use purrdf_lex::json::{self, Object, Value};

const NETWORK: Network = Network::Development;
const HOUR: i64 = 60 * 60 * 1000;

fn record() -> Object {
    match json::read(include_str!("fixture/account.json")) {
        Ok(Value::Object(ref mut record)) => std::mem::take(record),
        _ => Object::new(),
    }
}

fn items<'a>(record: &'a Object, name: &str) -> &'a [Value] {
    record
        .get(name)
        .and_then(Value::as_array)
        .expect("an array")
}

fn object(value: &Value) -> &Object {
    value.as_object().expect("an object")
}

fn text<'a>(object: &'a Object, name: &str) -> &'a str {
    object.get(name).and_then(Value::as_str).expect("a text")
}

fn did(record: &Object) -> Did {
    Did::new(text(record, "did")).expect("a DID")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("a digit");
        out
    })
}

fn history(record: &Object) -> History {
    let entries = items(record, "entries");
    let verify = |key: &PublicKey, message: &[u8], signature: &[u8; 64]| {
        let digest = hex(Cid::of(Codec::Raw, message).digest());
        entries.iter().map(object).any(|entry| {
            text(entry, "signer") == key.to_did_key()
                && text(entry, "messageSha256") == digest
                && text(entry, "signature") == hex(signature)
        })
    };
    let log = entries.iter().map(|entry| {
        let entry = object(entry).get("log").expect("a log entry");
        json::write_compact(entry)
    });
    let log = format!("[{}]", log.collect::<Vec<_>>().join(","));
    History::replay(&did(record), &log, NETWORK, &verify).expect("a log")
}

/// The identity in the DID document that followed entry `index`.
fn identity(record: &Object, index: usize) -> Identity {
    let entry = object(&items(record, "entries")[index]);
    let document = json::write_compact(entry.get("document").expect("a document"));
    Identity::from_document(&did(record), &document, NETWORK).expect("a document")
}

#[test]
fn the_log_and_the_documents_tell_the_same_life() {
    let record = record();
    let history = history(&record);
    let operations = history.operations();
    assert_eq!(operations.len(), 5);
    for (index, operation) in operations.iter().enumerate() {
        let state = operation.state.as_ref().expect("a state");
        assert_eq!(state.identity, identity(&record, index), "entry {index}");
        // The generator states the keys, so a key lost on both sides shows.
        let entry = object(&items(&record, "entries")[index]);
        let document = object(entry.get("document").expect("a document"));
        let methods = items(document, "verificationMethod").iter().map(object);
        let stated: Vec<_> = methods
            .map(|method| format!("did:key:{}", text(method, "publicKeyMultibase")))
            .collect();
        let signing = state.identity.signing_key().map(|key| key.0.to_did_key());
        let spaces = state
            .identity
            .kem_key()
            .map(|key| key.public_key().to_did_key());
        assert_eq!([signing, spaces].map(Option::unwrap_or_default), *stated);
    }
    let undone: Vec<_> = operations.iter().map(|entry| entry.undone_by).collect();
    assert_eq!(undone, [None, None, None, Some(4), None]);

    let start = record.get("start").and_then(Value::as_i64).expect("a time");
    let host = |hours| {
        let operation = history.at(start + hours * HOUR)?;
        let host = operation.state.as_ref()?.identity.host()?;
        Some(host.host().to_owned())
    };
    for (hours, expected) in [
        (99, "old.test"),
        (100, "new.test"),
        (339, "new.test"),
        (340, "safe.test"),
    ] {
        assert_eq!(host(hours).as_deref(), Some(expected), "{hours}");
    }
}

#[test]
fn a_host_writes_until_the_account_leaves_it() {
    let record = record();
    let max_age = 1000;
    let mut account = Account::new(identity(&record, 0), AccountStatus::ACTIVE, 0);
    // The entry that a change adds, and the host of the account after it.
    for (now, index, moved_to) in [
        (100, 1, Some("https://new.test")),
        // Only the handle changes.
        (200, 2, None),
        (300, 3, Some("https://bad.test")),
        (400, 4, Some("https://safe.test")),
    ] {
        let before = identity(&record, index - 1);
        let host = before.host().expect("a host");
        let key = before.signing_key().expect("a key");
        let write = |account: &Account, now| account.check_writer(host, key, now, max_age);
        assert_eq!(write(&account, now), Ok(()));

        // An event tells of the change, and the resolver is down at first.
        account.expire(now);
        assert_eq!(write(&account, now + 50), Err(WriteRefusal::Stale));
        assert!(account.refresh(identity(&record, index), now + 60));
        let expected = moved_to.map_or(Ok(()), |host| {
            let host = Endpoint::parse(host, NETWORK).expect("a host");
            Err(WriteRefusal::OtherHost(host))
        });
        assert_eq!(write(&account, now + 60), expected, "entry {index}");
    }
    assert_eq!(account.identity().did(), &did(&record));
}

#[test]
fn recorded_lookups_confirm_a_handle_or_say_why_not() {
    let record = record();
    let lookups = items(&record, "lookups");
    assert_eq!(lookups.len(), 8);
    for lookup in lookups.iter().map(object) {
        let dns = lookup.get("txt").and_then(Value::as_array);
        let dns = dns.map_or(Answer::Unavailable, |records| {
            Answer::from_txt(records.iter().filter_map(Value::as_str))
        });
        let https = lookup.get("https").and_then(Value::as_object);
        let https = https.map_or(Answer::Unavailable, |response| {
            let status = response.get("status").and_then(Value::as_u64);
            let status = status.and_then(|status| u16::try_from(status).ok());
            Answer::from_well_known(status.expect("a status"), text(response, "body").as_bytes())
        });
        let claimed = lookup.get("claimedBy").and_then(Value::as_u64);
        let claimed = claimed.and_then(|index| usize::try_from(index).ok());
        let handle = Handle::new(text(lookup, "handle")).expect("a handle");
        let discovery = Discovery { handle, dns, https };
        let confirmation =
            identity(&record, claimed.expect("an index")).confirm(&discovery, NETWORK);
        let result = match confirmation {
            Confirmation::Confirmed(_) => "confirmed",
            Confirmation::Reassigned(_) => "reassigned",
            Confirmation::Ambiguous => "ambiguous",
            Confirmation::Absent => "absent",
            Confirmation::Unresolved => "unresolved",
            Confirmation::Unclaimed | Confirmation::Reserved => "never looked up",
        };
        assert_eq!(result, text(lookup, "result"), "{}", text(lookup, "event"));
    }
}
