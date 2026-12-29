// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The right of a host to write for an account.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use purrack_atproto::{Did, Limits, Object};
use purrack_identity::{
    Account, AccountStatus, Endpoint, Identity, Network, PublicKey, Reason, SigningKey,
    WriteRefusal,
};

const ACCOUNT: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const OTHER: &str = "did:plc:yk4dd2qkboz2yv6tpubpc6co";
const OLD_KEY: &str = "zQ3shqwJEJyMBsBXCWyCBpUBMqxcon9oHB7mCvx4sSpMdLJwc";
const NEW_KEY: &str = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";
const NOW: i64 = 1_800_000_000_000;
const MAX_AGE: u64 = 1000;

fn did(text: &str) -> Did {
    Did::new(text).expect("a DID")
}

fn endpoint(host: &str) -> Endpoint {
    Endpoint::parse(&format!("https://{host}"), Network::Public).expect("an endpoint")
}

fn key(text: &str) -> SigningKey {
    SigningKey(PublicKey::from_multikey(text).expect("a key"))
}

/// The document of `account` with a host and a signing key, either of which may
/// be a text that is not valid.
fn identity(account: &str, host: &str, key: &str) -> Identity {
    let text = format!(
        r##"{{"id":"{account}","verificationMethod":[{{"id":"#atproto","type":"Multikey",
                "controller":"{account}","publicKeyMultibase":"{key}"}}],
            "service":[{{"id":"#atproto_pds","type":"AtprotoPersonalDataServer",
                "serviceEndpoint":"https://{host}"}}]}}"##
    );
    Identity::from_document(&did(account), &text, Network::Public).expect("a document")
}

fn active(host: &str, key: &str) -> Account {
    Account::new(identity(ACCOUNT, host, key), AccountStatus::ACTIVE, NOW)
}

#[test]
fn a_move_or_a_new_key_ends_the_right_to_write() {
    let (old, new) = (endpoint("old.cat.com"), endpoint("new.cat.com"));
    let (old_key, new_key) = (key(OLD_KEY), key(NEW_KEY));
    let mut account = active("old.cat.com", OLD_KEY);
    assert_eq!(account.check_writer(&old, &old_key, NOW, MAX_AGE), Ok(()));

    assert!(account.refresh(identity(ACCOUNT, "new.cat.com", NEW_KEY), NOW + 1));
    let check = |host, key| account.check_writer(host, key, NOW + 1, MAX_AGE);
    assert_eq!(
        check(&old, &old_key),
        Err(WriteRefusal::OtherHost(new.clone()))
    );
    assert_eq!(
        check(&new, &old_key),
        Err(WriteRefusal::OtherSigningKey(new_key))
    );
    assert_eq!(check(&new, &new_key), Ok(()));

    for (host, key, refusal) in [
        ("new.cat.com", "none", WriteRefusal::NoSigningKey),
        ("10.0.0.1", NEW_KEY, WriteRefusal::NoHost),
    ] {
        let account = active(host, key);
        assert_eq!(
            account.check_writer(&new, &new_key, NOW, MAX_AGE),
            Err(refusal)
        );
    }
}

#[test]
fn an_old_document_or_a_sign_of_change_ends_the_right_to_write() {
    let (host, signing) = (endpoint("old.cat.com"), key(OLD_KEY));
    let mut account = active("old.cat.com", OLD_KEY);
    let check = |account: &Account, now| account.check_writer(&host, &signing, now, MAX_AGE);

    // The document outlives a resolver that is down for a short time.
    assert_eq!(check(&account, NOW + 1000), Ok(()));
    for now in [NOW + 1001, NOW - 1, i64::MIN, i64::MAX] {
        assert_eq!(check(&account, now), Err(WriteRefusal::Stale), "{now}");
    }

    account.expire(NOW);
    assert_eq!(check(&account, NOW), Err(WriteRefusal::Stale));
    // The document of another account does not make this one current.
    assert!(!account.refresh(identity(OTHER, "old.cat.com", OLD_KEY), NOW + 1));
    assert_eq!(check(&account, NOW), Err(WriteRefusal::Stale));
    assert_eq!(account.identity().did(), &did(ACCOUNT));
    assert!(account.refresh(identity(ACCOUNT, "old.cat.com", OLD_KEY), NOW + 1));
    assert_eq!(check(&account, NOW + 1), Ok(()));
}

#[test]
fn a_late_answer_does_not_give_a_former_host_its_right_back() {
    let (host, signing) = (endpoint("old.cat.com"), key(OLD_KEY));
    let old = || identity(ACCOUNT, "old.cat.com", OLD_KEY);
    let new = || identity(ACCOUNT, "new.cat.com", OLD_KEY);
    let check = |account: &Account| account.check_writer(&host, &signing, NOW + 10, MAX_AGE);

    // Two lookups cross.
    let mut account = Account::new(old(), AccountStatus::ACTIVE, NOW);
    assert!(account.refresh(new(), NOW + 5));
    let moved = Err(WriteRefusal::OtherHost(endpoint("new.cat.com")));
    for started in [NOW + 4, NOW + 5] {
        assert!(!account.refresh(old(), started));
        assert_eq!(check(&account), moved);
    }

    // The document changes during a lookup, and the signs of it cross too.
    let mut account = Account::new(old(), AccountStatus::ACTIVE, NOW);
    account.expire(NOW + 5);
    account.expire(NOW + 2);
    for started in [NOW + 3, NOW + 5] {
        assert!(!account.refresh(old(), started));
        assert_eq!(check(&account), Err(WriteRefusal::Stale));
    }
    assert!(account.refresh(new(), NOW + 6));
    assert_eq!(check(&account), moved);
}

#[test]
fn the_flag_and_not_the_reason_decides_whether_an_account_is_active() {
    let read = |members: &str| {
        let text = format!(r#"{{"did":"{ACCOUNT}"{members}}}"#);
        let object = Object::from_json(&text, Limits::DEFAULT).expect("an object");
        AccountStatus::read(&did(ACCOUNT), &object)
    };
    let write = |members: &str| {
        let mut account = active("old.cat.com", OLD_KEY);
        account.status = read(members).expect("a status");
        account.check_writer(&endpoint("old.cat.com"), &key(OLD_KEY), NOW, MAX_AGE)
    };
    assert_eq!(write(r#","active":true,"rev":"3jzfcijpj2z2a""#), Ok(()));
    assert_eq!(write(r#","active":true,"status":"throttled""#), Ok(()));
    for (status, reason) in [
        ("deactivated", Reason::Deactivated),
        ("deleted", Reason::Deleted),
        ("throttled", Reason::Throttled),
        ("new-state", Reason::Other("new-state".to_owned())),
    ] {
        let refusal = write(&format!(r#","active":false,"status":"{status}""#));
        assert_eq!(refusal, Err(WriteRefusal::Inactive(Some(reason))));
    }
    assert_eq!(
        write(r#","active":false"#),
        Err(WriteRefusal::Inactive(None))
    );

    for wrong in ["", r#","active":"true""#, r#","active":true,"status":1"#] {
        assert_eq!(read(wrong), None, "{wrong}");
    }
    let other = Object::from_json(
        &format!(r#"{{"did":"{OTHER}","active":true}}"#),
        Limits::DEFAULT,
    );
    let other = other.expect("an object");
    assert_eq!(AccountStatus::read(&did(ACCOUNT), &other), None);
}
