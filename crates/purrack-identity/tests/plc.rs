// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The replay of `did:plc` operation logs with synthetic accounts.
//!
//! A hash of the key and the message stands in for a signature, because the
//! rules of the log do not depend on the curve.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use std::cell::Cell;

use purrack_atproto::{Cid, Codec, Data, Did, Handle, Limits, Object};
use purrack_identity::{
    Draft, DraftError, Endpoint, History, KemKey, Network, PlcError, PlcProblem, PublicKey,
    RotationKey, SigningKey,
};

const HOUR: i64 = 60 * 60 * 1000;
/// 2026-01-01T00:00:00Z.
const START: i64 = 1_767_225_600_000;

const STRONG: u8 = 1;
const WEAK: u8 = 2;
const SIGNING: u8 = 3;
const STRANGER: u8 = 4;

/// One of six public keys.
fn key(seed: u8) -> PublicKey {
    // Any x coordinate serves, because no curve arithmetic runs here.
    let known = [
        "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo",
        "zDnaeTiq1PdzvZXUaMdezchcMJQpBdH2VN4pgrrEhMCCbmwSb",
        "zQ3shqwJEJyMBsBXCWyCBpUBMqxcon9oHB7mCvx4sSpMdLJwc",
        "zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
        "zQ3shtxV1FrJfhqE1dvxYRcCknWNjHc3c5X1y3ZSoPDi2aur2",
        "zQ3shZc2QzApp2oymGvQbzP8eKheVshBHbU4ZYjeXqwSKEn6N",
    ];
    PublicKey::from_multikey(known[usize::from(seed) - 1]).expect("a key")
}

fn sign(key: &PublicKey, message: &[u8]) -> [u8; 64] {
    let covered = [key.point(), message].concat();
    let digest = *Cid::of(Codec::Raw, &covered).digest();
    let mut signature = [0; 64];
    signature[..32].copy_from_slice(&digest);
    signature[32..].copy_from_slice(&digest);
    signature[32] &= 0x7F;
    signature
}

fn verify(key: &PublicKey, message: &[u8], signature: &[u8; 64]) -> bool {
    sign(key, message) == *signature
}

fn base64url(bytes: &[u8]) -> String {
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let chunk = |chunk: &[u8]| {
        let mut word = [0; 4];
        word[1..=chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes(word);
        (0..=chunk.len())
            .map(|place| char::from(digits[(word >> (18 - 6 * place) & 63) as usize]))
            .collect::<String>()
    };
    bytes.chunks(3).map(chunk).collect()
}

/// An operation log under construction.
#[derive(Clone, Default)]
struct Log {
    did: String,
    cids: Vec<String>,
    entries: Vec<(Object, i64, bool)>,
}

impl Log {
    /// Add an operation with these JSON members, signed by `signer`, `hours`
    /// after the start.
    fn push(&mut self, members: &str, previous: Option<usize>, signer: u8, hours: i64) {
        let previous = previous.map_or("null".to_owned(), |index| {
            format!(r#""{}""#, self.cids[index])
        });
        let text = format!(r#"{{{members},"prev":{previous}}}"#);
        let unsigned = Object::from_json(&text, Limits::DEFAULT).expect("an operation");
        let signature = base64url(&sign(&key(signer), &unsigned.to_drisl()));
        let mut fields = unsigned.into_entries();
        fields.push(("sig".to_owned(), Data::String(signature)));
        self.push_signed(Object::new(fields).expect("an operation"), hours);
    }

    fn push_signed(&mut self, operation: Object, hours: i64) {
        let cid = operation.cid();
        if self.cids.is_empty() {
            // The digits of a CID start 32 bits before the hash, so shift them.
            let raw = cid.digest();
            let bits = raw
                .iter()
                .flat_map(|byte| (0..8).rev().map(move |place| byte >> place & 1));
            let bits: Vec<u8> = bits.collect();
            let digits = bits.chunks(5).take(24).map(|five| {
                let five = five.iter().fold(0, |sum, bit| sum * 2 + bit);
                char::from(if five < 26 {
                    b'a' + five
                } else {
                    b'2' + five - 26
                })
            });
            self.did = "did:plc:".chars().chain(digits).collect();
        }
        self.cids.push(cid.to_string());
        self.entries.push((operation, START + hours * HOUR, false));
    }

    fn undone(mut self, indexes: &[usize]) -> Self {
        for &index in indexes {
            self.entries[index].2 = true;
        }
        self
    }

    fn did(&self) -> Did {
        Did::new(&*self.did).expect("a DID")
    }

    fn json(&self) -> String {
        let entries = self.entries.iter().zip(&self.cids);
        let entries = entries.map(|((operation, time, undone), cid)| {
            let hours = (time - START) / HOUR;
            format!(
                r#"{{"did":"{}","cid":"{cid}","nullified":{undone},"operation":{},
                    "createdAt":"2026-01-{:02}T{:02}:00:00.000Z"}}"#,
                self.did,
                operation.to_json(),
                hours / 24 + 1,
                hours % 24,
            )
        });
        format!("[{}]", entries.collect::<Vec<_>>().join(","))
    }

    fn replay(&self) -> Result<History, PlcError> {
        History::replay(&self.did(), &self.json(), Network::Public, &verify)
    }
}

/// The members of an operation for the host `host` with these rotation keys.
fn account(host: &str, rotation: &[u8]) -> String {
    let rotation: Vec<_> = rotation
        .iter()
        .map(|&seed| format!(r#""{}""#, key(seed).to_did_key()))
        .collect();
    format!(
        r#""type":"plc_operation","alsoKnownAs":["at://tom.cat.com"],"rotationKeys":[{}],
           "verificationMethods":{{"atproto":"{}","atproto_kem":"{}"}},
           "services":{{"atproto_pds":{{"type":"AtprotoPersonalDataServer",
               "endpoint":"https://{host}"}}}}"#,
        rotation.join(","),
        key(SIGNING).to_did_key(),
        key(WEAK).to_did_key(),
    )
}

fn endpoint(host: &str) -> Endpoint {
    Endpoint::parse(&format!("https://{host}"), Network::Public).expect("an endpoint")
}

fn problem(result: Result<History, PlcError>) -> (usize, PlcProblem) {
    let error = result.expect_err("a refusal");
    (error.entry, error.problem)
}

#[test]
fn a_move_keeps_the_did_and_shows_who_held_the_account_when() {
    let mut log = Log::default();
    log.push(&account("old.cat.com", &[STRONG, WEAK]), None, STRONG, 0);
    log.push(&account("new.cat.com", &[STRONG]), Some(0), WEAK, 10);
    let history = log.replay().expect("a log");

    let host = |hours| {
        let operation = history.at(START + hours * HOUR)?;
        operation.state.as_ref()?.identity.host().cloned()
    };
    assert_eq!(host(-1), None);
    assert_eq!(host(9), Some(endpoint("old.cat.com")));
    assert_eq!(host(10), Some(endpoint("new.cat.com")));

    let current = history.current().expect("an operation");
    assert_eq!(current.signer, RotationKey(key(WEAK)));
    let state = current.state.as_ref().expect("a state");
    assert_eq!(state.identity.did(), &log.did());
    assert_eq!(state.rotation_keys, [RotationKey(key(STRONG))]);
    let signing = state.identity.signing_key().expect("a key");
    assert_eq!(signing.0, key(SIGNING));
    let kem = state.identity.kem_key().map(KemKey::public_key);
    assert_eq!(kem, Some(&key(WEAK)));

    // The key that the move removed controls the account no longer.
    log.push(&account("bad.cat.com", &[WEAK]), Some(1), WEAK, 11);
    assert_eq!(problem(log.replay()), (2, PlcProblem::Unauthorized));
}

#[test]
fn a_stronger_key_recovers_the_account_within_three_days() {
    let mut stolen = Log::default();
    stolen.push(&account("old.cat.com", &[STRONG, WEAK]), None, STRONG, 0);
    stolen.push(&account("bad.cat.com", &[WEAK]), Some(0), WEAK, 10);
    stolen.push(&account("worse.cat.com", &[WEAK]), Some(1), WEAK, 20);

    let recover = |signer, hours| {
        let mut log = stolen.clone();
        log.push(&account("new.cat.com", &[STRONG]), Some(0), signer, hours);
        log
    };
    let history = recover(STRONG, 82).undone(&[1, 2]).replay().expect("a log");
    let current = history.current().and_then(|now| now.state.as_ref());
    let current = current.expect("a state");
    assert_eq!(current.identity.host(), Some(&endpoint("new.cat.com")));
    let undone: Vec<_> = history.operations().iter().map(|op| op.undone_by).collect();
    assert_eq!(undone, [None, Some(3), Some(3), None]);

    // The log must say which operations fell.
    assert_eq!(
        problem(recover(STRONG, 82).replay()),
        (1, PlcProblem::WrongStatus)
    );
    assert_eq!(
        problem(recover(STRONG, 83).undone(&[1, 2]).replay()),
        (3, PlcProblem::TooLate)
    );
    assert_eq!(
        problem(recover(WEAK, 30).undone(&[1, 2]).replay()),
        (3, PlcProblem::Unauthorized)
    );

    // An undone operation cannot be continued.
    let mut log = recover(STRONG, 30).undone(&[1, 2]);
    log.push(&account("bad.cat.com", &[WEAK]), Some(2), WEAK, 31);
    assert_eq!(problem(log.replay()), (4, PlcProblem::UnknownPrevious));
}

#[test]
fn a_tombstone_ends_the_did_until_a_stronger_key_undoes_it() {
    let mut log = Log::default();
    log.push(&account("old.cat.com", &[STRONG, WEAK]), None, WEAK, 0);
    log.push(r#""type":"plc_tombstone""#, Some(0), WEAK, 1);
    let ended = log.replay().expect("a log");
    assert_eq!(ended.current().map(|now| now.state.is_none()), Some(true));

    let mut after = log.clone();
    after.push(&account("old.cat.com", &[WEAK]), Some(1), WEAK, 2);
    assert_eq!(problem(after.replay()), (2, PlcProblem::Unauthorized));

    log.push(&account("old.cat.com", &[STRONG]), Some(0), STRONG, 2);
    let undone = log.undone(&[1]).replay().expect("a log");
    assert_eq!(undone.current().map(|now| now.state.is_some()), Some(true));
}

#[test]
fn a_first_operation_in_the_old_form_is_read() {
    let mut log = Log::default();
    let members = format!(
        r#""type":"create","handle":"tom.cat.com","service":"https://old.cat.com",
           "signingKey":"{}","recoveryKey":"{}""#,
        key(SIGNING).to_did_key(),
        key(STRONG).to_did_key(),
    );
    log.push(&members, None, SIGNING, 0);
    log.push(&account("new.cat.com", &[STRONG]), Some(0), STRONG, 1);
    let history = log.replay().expect("a log");
    let first = history.operations()[0].state.as_ref().expect("a state");
    let rotation = [STRONG, SIGNING].map(|seed| RotationKey(key(seed)));
    assert_eq!(first.rotation_keys, rotation);
    assert_eq!(first.identity.host(), Some(&endpoint("old.cat.com")));
    let handle = first.identity.claimed_handle().map(ToString::to_string);
    assert_eq!(handle.as_deref(), Some("tom.cat.com"));
}

#[test]
fn the_old_form_is_a_first_operation_alone_and_may_claim_no_valid_handle() {
    let old = |handle: &str| {
        format!(
            r#""type":"create","handle":"{handle}","service":"https://old.cat.com",
               "signingKey":"{}","recoveryKey":"{}""#,
            key(SIGNING).to_did_key(),
            key(STRONG).to_did_key(),
        )
    };
    let mut log = Log::default();
    log.push(&old("tom_cat.cat.com"), None, STRONG, 0);
    let history = log.replay().expect("a log");
    let first = history.operations()[0].state.as_ref().expect("a state");
    assert_eq!(first.identity.claimed_handle(), None);

    log.push(&old("tom.cat.com"), Some(0), STRONG, 1);
    assert_eq!(problem(log.replay()), (1, PlcProblem::Malformed));
}

#[test]
fn an_operation_is_limited_before_any_signature_is_checked() {
    let replay = |members: &str| {
        let mut log = Log::default();
        log.push(members, None, WEAK, 0);
        let calls = Cell::new(0);
        let count = |key: &PublicKey, message: &[u8], signature: &[u8; 64]| {
            calls.set(calls.get() + 1);
            verify(key, message, signature)
        };
        let result = History::replay(&log.did(), &log.json(), Network::Public, &count);
        (
            result.map(|_| ()).map_err(|error| error.problem),
            calls.get(),
        )
    };
    // The directory holds operations with ten keys and with repeated ones.
    let mut keys = [STRONG; 11];
    keys[9] = WEAK;
    assert_eq!(replay(&account("old.cat.com", &keys[..10])), (Ok(()), 10));
    let refused = (Err(PlcProblem::TooLarge), 0);
    assert_eq!(replay(&account("old.cat.com", &keys)), refused);
    let long = format!(
        r#"{},"note":"{}""#,
        account("old.cat.com", &[WEAK]),
        "a".repeat(7500)
    );
    assert_eq!(replay(&long), refused);
}

#[test]
fn a_second_recovery_keeps_the_trace_of_the_first() {
    let mut log = Log::default();
    log.push(
        &account("a.cat.com", &[STRONG, SIGNING, WEAK]),
        None,
        STRONG,
        0,
    );
    log.push(&account("b.cat.com", &[WEAK]), Some(0), WEAK, 1);
    log.push(&account("c.cat.com", &[SIGNING]), Some(0), SIGNING, 2);
    log.push(&account("d.cat.com", &[STRONG]), Some(0), STRONG, 3);
    let history = log.undone(&[1, 2]).replay().expect("a log");
    let undone: Vec<_> = history.operations().iter().map(|op| op.undone_by).collect();
    assert_eq!(undone, [None, Some(2), Some(3), None]);
}

#[test]
fn a_draft_changes_one_part_and_keeps_the_others() {
    let mut log = Log::default();
    let members = account("old.cat.com", &[STRONG, WEAK])
        .replace(
            r#"["at://tom.cat.com"]"#,
            r#"["https://cat.com","at://tom.cat.com"]"#,
        )
        .replace(
            r#""services":{"#,
            r#""services":{"labeler":{"type":"Label","endpoint":"x"},"#,
        );
    log.push(&members, None, STRONG, 0);
    let mut history = log.replay().expect("a log");

    let mut draft = Draft::after(history.current().expect("an operation")).expect("a draft");
    draft.set_handle(&Handle::new("Kit.cat.com").expect("a handle"));
    draft.set_signing_key(&SigningKey(key(STRANGER)));
    draft.set_kem_key(&KemKey::new(key(STRONG)).expect("a P-256 key"));
    let message = draft.message().expect("a message");
    let mut append = |signer, hours| {
        let operation = draft
            .sign(&sign(&key(signer), &message))
            .expect("an operation");
        history.append(operation, START + hours * HOUR, Network::Public, &verify)?;
        Ok(history.clone())
    };
    // A refused operation leaves the history as it was.
    assert_eq!(append(STRANGER, 1), Err(PlcProblem::Unauthorized));
    let history = append(WEAK, 1).expect("a change");

    let now = history.current().expect("an operation");
    let state = now.state.as_ref().expect("a state");
    let handle = state.identity.claimed_handle().map(Handle::as_str);
    assert_eq!(handle, Some("kit.cat.com"));
    assert_eq!(
        state.identity.signing_key(),
        Some(&SigningKey(key(STRANGER)))
    );
    assert_eq!(state.identity.host(), Some(&endpoint("old.cat.com")));
    let kem = state.identity.kem_key().map(KemKey::public_key);
    assert_eq!(kem, Some(&key(STRONG)));
    assert_eq!(state.rotation_keys.len(), 2);
    let kept = now.signed.to_json();
    assert!(
        kept.contains(r#"["at://kit.cat.com","https://cat.com"]"#),
        "{kept}"
    );
    assert!(
        kept.contains(r#""labeler":{"type":"Label","endpoint":"x"}"#),
        "{kept}"
    );
}

#[test]
fn a_draft_needs_a_permitted_list_of_rotation_keys() {
    for inherited in [&[1, 2, 3, 4, 5, 6][..], &[STRONG, WEAK, STRONG]] {
        let mut log = Log::default();
        log.push(&account("old.cat.com", inherited), None, STRONG, 0);
        let history = log.replay().expect("a log");
        let mut draft = Draft::after(&history.operations()[0]).expect("a draft");
        draft.set_host(&endpoint("new.cat.com"));
        assert_eq!(draft.message(), Err(DraftError::RotationKeys));
        assert_eq!(draft.sign(&[0; 64]), Err(DraftError::RotationKeys));
        draft.set_rotation_keys(&[1, 2, 3, 4, 5].map(|seed| RotationKey(key(seed))));
        assert!(draft.message().is_ok());
    }
    assert_eq!(Draft::first(&[]).message(), Err(DraftError::RotationKeys));
}

#[test]
fn a_draft_turns_the_old_form_into_the_current_one() {
    for (handle, service) in [
        ("tom.cat.com", "https://old.cat.com"),
        // The directory reads these in the same way.
        ("at://tom.cat.com", "old.cat.com"),
        ("https://tom.cat.com", "old.cat.com"),
    ] {
        let mut log = Log::default();
        let members = format!(
            r#""type":"create","handle":"{handle}","service":"{service}",
           "signingKey":"{}","recoveryKey":"{}""#,
            key(SIGNING).to_did_key(),
            key(STRONG).to_did_key(),
        );
        log.push(&members, None, STRONG, 0);
        let mut history = log.replay().expect("a log");
        let before = history.current().expect("an operation").clone();
        let draft = Draft::after(&before).expect("a draft");
        let message = draft.message().expect("a message");
        let operation = draft
            .sign(&sign(&key(STRONG), &message))
            .expect("an operation");
        let appended = history.append(operation, START + HOUR, Network::Public, &verify);
        assert_eq!(appended, Ok(()));
        let after = history.current().expect("an operation");
        assert_eq!(after.signed.text("type"), Some("plc_operation"));
        assert_eq!(after.state, before.state);
        let identity = &after.state.as_ref().expect("a state").identity;
        let claimed = identity.claimed_handle().map(Handle::as_str);
        assert_eq!(claimed, Some("tom.cat.com"));
        assert_eq!(identity.host(), Some(&endpoint("old.cat.com")));

        // The old form has no list of services, and new services still replace its host.
        let mut moved = Draft::after(&before).expect("a draft");
        let services = r#"{"services":{"atproto_pds":
            {"type":"AtprotoPersonalDataServer","endpoint":"https://new.cat.com"}}}"#;
        let services = Object::from_json(services, Limits::DEFAULT);
        moved
            .replace(&services.expect("an object"))
            .expect("services");
        let message = moved.message().expect("a message");
        let has = |text: &str| {
            message
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        assert!(has("https://new.cat.com") && !has("old.cat.com"));
    }
}

#[test]
fn a_changed_log_is_refused() {
    let mut log = Log::default();
    log.push(&account("old.cat.com", &[STRONG, WEAK]), None, STRONG, 5);
    log.push(&account("new.cat.com", &[STRONG]), Some(0), STRONG, 6);
    assert!(log.replay().is_ok());

    let mut foreign = Log::default();
    foreign.push(&account("old.cat.com", &[STRONG]), None, STRANGER, 0);
    assert_eq!(problem(foreign.replay()), (0, PlcProblem::Unauthorized));

    let read =
        |did: &Did, text: &str| problem(History::replay(did, text, Network::Public, &verify));
    let did = log.did();
    let text = log.json();
    assert_eq!(read(&foreign.did(), &text), (0, PlcProblem::OtherDid));
    let renamed = text.replace(&log.did, &foreign.did);
    assert_eq!(read(&foreign.did(), &renamed), (0, PlcProblem::OtherDid));
    let edited = text.replace("https://new.cat.com", "https://bad.cat.com");
    assert_eq!(read(&did, &edited), (1, PlcProblem::OtherCid));
    let late = text.replace("T05:", "T07:");
    assert_eq!(read(&did, &late), (1, PlcProblem::OutOfOrder));
    for wrong in ["", "[]", "{}", "[1"] {
        assert_eq!(read(&did, wrong), (0, PlcProblem::NotALog), "{wrong}");
    }
    assert_eq!(read(&did, "[{}]"), (0, PlcProblem::Malformed));
    assert_eq!(read(&did, &" ".repeat(1 << 21)), (0, PlcProblem::TooLong));

    // A last digit with other unused bits spells the same signature.
    let (operation, ..) = &log.entries[0];
    let signature = operation.text("sig").expect("a signature");
    let (body, last) = signature.split_at(85);
    let next = char::from(last.as_bytes()[0] + 1);
    let mut fields = operation.clone().into_entries();
    fields.retain(|(name, _)| name != "sig");
    fields.push(("sig".to_owned(), Data::String(format!("{body}{next}"))));
    let mut respelled = Log::default();
    respelled.push_signed(Object::new(fields).expect("an operation"), 0);
    assert_eq!(problem(respelled.replay()), (0, PlcProblem::Malformed));

    let mut twice = log.clone();
    twice.push(&account("old.cat.com", &[STRONG]), None, STRONG, 7);
    assert_eq!(problem(twice.replay()), (2, PlcProblem::UnknownPrevious));
}

#[test]
fn an_operation_with_the_upper_s_is_refused() {
    let draft = Draft::first(&[RotationKey(key(STRONG))]);
    let mut signature = sign(&key(STRONG), &draft.message().expect("a message"));
    let begin = |signature: &[u8; 64]| {
        let operation = draft.sign(signature).expect("an operation");
        // ECDSA itself accepts both values of s.
        History::begin(operation, START, Network::Development, &|_, _, _| true).err()
    };
    assert_eq!(begin(&signature), None);
    signature[32] |= 0x80;
    assert_eq!(begin(&signature), Some(PlcProblem::Unauthorized));
}
