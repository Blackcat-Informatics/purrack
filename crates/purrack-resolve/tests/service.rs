// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What a server answers, sends to the directory and learns from events, for one synthetic
//! account whose operations are made here.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use std::cell::Cell;
use std::time::Duration;

use purrack_atproto::{Cid, Codec, Did, Handle, Limits, Object as Fields};
use purrack_exchange::{
    Clock, Fetch, FetchError, Fetched, Fetching, TxtLookup, Unavailable, UnixTime,
};
use purrack_identity::{
    Account, AccountStatus, Confirmation, Draft, Endpoint, History, Identity, KemKey, Network,
    PublicKey, Purpose, RotationKey, SecretKey, SignError, SigningKey, WriteRefusal,
};
use purrack_resolve::{EventOutcome, LocalAccount, PublishError, ResolveError, Resolver};
use purrack_testkit::Replay;
use purrdf_lex::json::{self, Object, Value};

const NETWORK: Network = Network::Development;
const OWNER: &str = "zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo";
const SERVER: &str = "zQ3shqwJEJyMBsBXCWyCBpUBMqxcon9oHB7mCvx4sSpMdLJwc";
/// 2026-01-01T00:00:00Z, in milliseconds.
const START: i64 = 1_767_225_600_000;
const HOUR: i64 = 60 * 60 * 1000;
const HERE: &str = "https://here.test";

struct Dns;

/// A clock that always reads the same time.
#[derive(Clone, Copy, Debug)]
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(1_000_000))
    }
}

impl TxtLookup for Dns {
    fn txt(&self, _: &str, _: Duration) -> Result<Vec<String>, Unavailable> {
        Ok(Vec::new())
    }
}

fn public(text: &str) -> PublicKey {
    text.parse().expect("a key")
}

fn endpoint(text: &str) -> Endpoint {
    Endpoint::parse(text, NETWORK).expect("an endpoint")
}

fn handle(text: &str) -> Handle {
    Handle::new(text).expect("a handle")
}

/// Stands in for a signature: it differs for each key and message.
fn mark(key: &PublicKey, message: &[u8]) -> [u8; 64] {
    let digest = *Cid::of(Codec::Raw, message).digest();
    let mut signature = [0; 64];
    signature[..32].copy_from_slice(&digest);
    signature[32..].copy_from_slice(&digest);
    signature[32] = key.point()[1] / 4;
    signature
}

fn verify(key: &PublicKey, message: &[u8], signature: &[u8; 64]) -> bool {
    mark(key, message) == *signature
}

/// A key that the host holds for one purpose.
struct Secret(&'static str, Purpose);

impl SecretKey for Secret {
    fn public_key(&self) -> PublicKey {
        public(self.0)
    }

    fn sign(&self, purpose: Purpose, message: &[u8]) -> Result<[u8; 64], SignError> {
        if purpose == self.1 {
            Ok(mark(&self.public_key(), message))
        } else {
            Err(SignError::Purpose(purpose))
        }
    }
}

const ROTATION: Secret = Secret(SERVER, Purpose::PlcOperation);
const RECOVERY: Secret = Secret(OWNER, Purpose::PlcOperation);

/// The history of an account at this server, which starts with one operation.
fn begin() -> History {
    let mut draft = Draft::first(&[RotationKey(public(OWNER)), RotationKey(public(SERVER))]);
    draft.set_handle(&handle("tom.test"));
    draft.set_signing_key(&SigningKey(public(SERVER)));
    draft.set_host(&endpoint(HERE));
    let operation = draft.sign_with(&RECOVERY).expect("an operation");
    History::begin(operation, START, NETWORK, &verify).expect("a history")
}

fn local(history: &History) -> LocalAccount {
    LocalAccount {
        did: history.did().clone(),
        handle: handle("tom.test"),
        signing_key: SigningKey(public(SERVER)),
        kem_key: None,
        host: endpoint(HERE),
        rotation_key: RotationKey(public(SERVER)),
        recovery_key: Some(RotationKey(public(OWNER))),
    }
}

/// `history` with the change of `change`, one hour after its last operation.
fn changed(history: &History, key: &Secret, change: impl FnOnce(&mut Draft)) -> History {
    let last = history.current().expect("an operation");
    let mut draft = Draft::after(last).expect("a draft");
    change(&mut draft);
    let operation = draft.sign_with(key).expect("an operation");
    let mut next = history.clone();
    let now = last.accepted_at + HOUR;
    next.append(operation, now, NETWORK, &verify)
        .expect("a valid operation");
    next
}

fn quoted(text: &str) -> String {
    json::write_compact(&Value::from(text))
}

fn get(url: &str, accept: &str, status: u16, body: &str) -> String {
    let body = quoted(body);
    format!(
        r#"{{"request":{{"method":"GET","target":"{url}","headers":[["accept","{accept}"]]}},"response":{{"status":{status},"body":{body}}}}}"#
    )
}

/// The directory answers with the log of `history`.
fn log(history: &History) -> String {
    let did = history.did();
    let entries = history.operations().iter().map(|operation| {
        let hour = (operation.accepted_at - START) / HOUR;
        format!(
            r#"{{"did":"{did}","cid":"{}","operation":{},"nullified":{},"createdAt":"2026-01-01T{hour:02}:00:00.000Z"}}"#,
            operation.cid,
            operation.signed.to_json(),
            operation.undone_by.is_some(),
        )
    });
    let entries: Vec<_> = entries.collect();
    let url = format!("https://plc.test/{did}/log/audit");
    get(
        &url,
        "application/json",
        200,
        &format!("[{}]", entries.join(",")),
    )
}

/// The directory takes the last operation of `next`, if `replaced` is still in force.
fn post(next: &History, replaced: Option<&Cid>, answer: &str) -> String {
    let matched = replaced.map_or_else(String::new, |cid| format!(r#",["if-match","\"{cid}\""]"#));
    let body = next
        .operations()
        .last()
        .expect("an operation")
        .signed
        .to_json();
    format!(
        r#"{{"request":{{"method":"POST","target":"https://plc.test/{}","headers":[["content-type","application/json"]{matched}],"body":{}}},{answer}}}"#,
        next.did(),
        quoted(&body),
    )
}

const TAKEN: &str = r#""response":{"status":200}"#;

fn well_known(name: &str, status: u16, did: &str) -> String {
    let url = format!("https://{name}/.well-known/atproto-did");
    get(&url, "text/plain", status, did)
}

fn document(did: &Did, status: u16, body: &str) -> String {
    let accept = "application/did+ld+json, application/json";
    get(&format!("https://plc.test/{did}"), accept, status, body)
}

/// Run `test` with exactly these exchanges.
fn with<R>(exchanges: &[String], test: impl FnOnce(&Resolver<&Replay, Dns, Still>) -> R) -> R {
    let file = format!(r#"{{"exchanges":[{}]}}"#, exchanges.join(","));
    let replay = Replay::from_json(&file).expect("exchanges");
    let resolver = Resolver::new(&replay, Dns, Still, NETWORK, endpoint("https://plc.test"));
    let result = test(&resolver);
    drop(resolver);
    assert_eq!(replay.finish(), Ok(()));
    result
}

fn fields(text: &str) -> Fields {
    Fields::from_json(text, Limits::DEFAULT).expect("an object")
}

fn value(text: &str) -> Value {
    json::read(text).expect("JSON")
}

#[test]
fn the_directory_takes_an_operation_only_in_place_of_the_one_it_follows() {
    let first = begin();
    let moved = changed(&first, &ROTATION, |draft| {
        draft.set_host(&endpoint("https://bad.test"));
    });
    // The owner follows the first operation again, so the move falls.
    let mut rescue = moved.clone();
    let draft = Draft::after(&first.operations()[0]).expect("a draft");
    let operation = draft.sign_with(&RECOVERY).expect("an operation");
    let later = START + 2 * HOUR;
    let appended = rescue.append(operation, later, NETWORK, &verify);
    appended.expect("a rescue");
    assert_eq!(rescue.operations()[1].undone_by, Some(2));

    let creation = first.operations()[0].cid;
    for (next, replaced) in [
        (&first, None),
        (&moved, Some(creation)),
        (&rescue, Some(moved.operations()[1].cid)),
    ] {
        let sent = post(next, replaced.as_ref(), TAKEN);
        assert_eq!(with(&[sent], |resolver| resolver.publish(next)), Ok(()));
    }
    let read = with(&[log(&rescue)], |resolver| {
        resolver.history(rescue.did(), &verify)
    });
    assert_eq!(read, Ok(rescue));

    let publish = |answer: &str| {
        let sent = post(&moved, Some(&creation), answer);
        with(&[sent], |resolver| resolver.publish(&moved))
    };
    let refused = publish(r#""response":{"status":412}"#);
    assert_eq!(refused, Err(PublishError::Refused(412)));
    for answer in [
        r#""response":{"status":502}"#,
        r#""response":{"status":302}"#,
        r#""response":{"status":200,"finalUrl":"https://elsewhere.test/"}"#,
        r#""transport":"refused""#,
    ] {
        let unknown = publish(answer);
        assert!(matches!(unknown, Err(PublishError::Unknown(_))), "{answer}");
    }
}

#[test]
fn a_log_that_does_not_hold_is_no_history() {
    let history = begin();
    let forged = log(&history).replace("here.test", "evil.test");
    let read = with(&[forged], |resolver| {
        resolver.history(history.did(), &verify)
    });
    assert!(matches!(read, Err(ResolveError::Log(_))), "{read:?}");
    let web = Did::new("did:web:cat.test").expect("a DID");
    let read = with(&[], |resolver| resolver.history(&web, &verify));
    assert!(matches!(read, Err(ResolveError::Method(_))), "{read:?}");
}

#[test]
fn an_account_takes_a_handle_that_names_it() {
    let history = begin();
    let account = local(&history);
    let did = history.did().as_str();
    let update = |exchanges: &[String], key: &Secret| {
        with(exchanges, |resolver| {
            resolver.update_handle(&account, "New.test", key, START + HOUR, &verify)
        })
    };
    let next = changed(&history, &ROTATION, |draft| {
        draft.set_handle(&handle("new.test"));
    });
    let named = well_known("new.test", 200, did);
    let replaced = history.operations()[0].cid;
    let sent = post(&next, Some(&replaced), TAKEN);
    let taken = update(&[named.clone(), log(&history), sent], &ROTATION);
    assert_eq!(taken, Ok(()));

    // Nothing is sent to the directory in these cases.
    let other = well_known("new.test", 200, "did:web:cat.test");
    let commits = Secret(SERVER, Purpose::Commit);
    for (exchanges, key, error) in [
        (vec![other], &ROTATION, "InvalidRequest"),
        (
            vec![well_known("new.test", 404, "")],
            &ROTATION,
            "HandleNotFound",
        ),
        (
            vec![well_known("new.test", 503, "")],
            &ROTATION,
            "UpstreamFailure",
        ),
        (
            vec![named.clone(), log(&history)],
            &commits,
            "InternalServerError",
        ),
        // The key of the owner could sign it, but it is not the key of this server.
        (vec![named, log(&history)], &RECOVERY, "InternalServerError"),
    ] {
        let refused = update(&exchanges, key).expect_err("a refusal");
        assert_eq!(refused.name, error);
    }

    // The server itself serves the document of a did:web.
    let web = LocalAccount {
        did: Did::new("did:web:cat.test").expect("a DID"),
        ..account.clone()
    };
    let named = well_known("new.test", 200, "did:web:cat.test");
    let checked = with(&[named], |resolver| {
        resolver.update_handle(&web, "new.test", &ROTATION, START, &verify)
    });
    assert_eq!(checked, Ok(()));
}

/// A host whose clock moves on 40 seconds with each request.
#[derive(Clone, Copy)]
struct Slow<'a>(&'a Replay, &'a Cell<u64>);

impl Fetch for Slow<'_> {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        self.1.set(self.1.get() + 40_000_000);
        (&self.0).fetch(request)
    }
}

impl Clock for Slow<'_> {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(self.1.get()))
    }
}

/// The log and the new operation of one call share its deadline, and so do the document and the
/// handle of one event.
#[test]
fn nothing_is_sent_after_the_deadline_of_a_call() {
    let history = begin();
    let account = local(&history);
    let did = history.did();
    let next = changed(&history, &ROTATION, |_| {});
    let operation = next.operations().last().expect("an operation");
    let operation = operation.signed.clone();
    let at_deadline = |exchange: String, test: &dyn Fn(&Resolver<Slow<'_>, Dns, Slow<'_>>)| {
        let file = format!(r#"{{"exchanges":[{exchange}]}}"#);
        let replay = Replay::from_json(&file).expect("exchanges");
        let now = Cell::new(0);
        let host = Slow(&replay, &now);
        let resolver = Resolver::new(host, Dns, host, NETWORK, endpoint("https://plc.test"));
        test(&resolver.with_deadline(Duration::from_secs(40)));
        // A second request would be one that the file lacks.
        replay.finish().expect("one request");
    };
    at_deadline(log(&history), &|resolver| {
        let sent =
            resolver.submit_plc_operation(&account, operation.clone(), START + HOUR, &verify);
        let error = sent.expect_err("the operation is not sent");
        assert_eq!(error.status, 502);
        assert_eq!(error.message, "the operation was not sent to the directory");
    });
    let key = SigningKey(public(SERVER));
    let identity = Identity::describe(did.clone(), &handle("tom.test"), key, None, endpoint(HERE));
    let event = fields(&format!(r#"{{"did":"{did}","seq":1}}"#));
    at_deadline(document(did, 200, &identity.to_document()), &|resolver| {
        let mut account = Account::new(identity.clone(), AccountStatus::ACTIVE, 0);
        let outcome = resolver.apply_event(&mut account, "#identity", &event, 100);
        assert_eq!(
            outcome,
            EventOutcome::Identity(Ok(Confirmation::Unresolved))
        );
    });
}

#[test]
fn an_operation_that_takes_the_account_away_is_signed_and_not_submitted() {
    let history = begin();
    let account = local(&history);
    let kem = KemKey::new(public(OWNER)).expect("a key");
    let submit = |next: &History, exchanges: &[String]| {
        let operation = next.operations().last().expect("an operation");
        with(exchanges, |resolver| {
            let operation = operation.signed.clone();
            resolver.submit_plc_operation(&account, operation, START + HOUR, &verify)
        })
    };
    let same = changed(&history, &ROTATION, |_| {});
    let replaced = history.operations()[0].cid;
    let sent = post(&same, Some(&replaced), TAKEN);
    assert_eq!(submit(&same, &[log(&history), sent]), Ok(same));
    // It is no P-256 key, so nobody can use it for Spaces.
    let unusable = fields(&format!(
        r#"{{"verificationMethods":{{"atproto":"did:key:{SERVER}","atproto_kem":"did:key:{SERVER}"}}}}"#
    ));
    let changes: [&dyn Fn(&mut Draft); 6] = [
        &|draft| draft.replace(&unusable).expect("a change"),
        &|draft| draft.set_host(&endpoint("https://there.test")),
        &|draft| draft.set_handle(&handle("other.test")),
        &|draft| draft.set_signing_key(&SigningKey(public(OWNER))),
        &|draft| draft.set_kem_key(&kem),
        &|draft| draft.set_rotation_keys(&[RotationKey(public(OWNER))]),
    ];
    for change in changes {
        let next = changed(&history, &ROTATION, change);
        let refused = submit(&next, &[log(&history)]).expect_err("a refusal");
        assert_eq!((refused.status, refused.name), (400, "InvalidRequest"));
    }

    // The owner moves away: the server signs what it would not submit.
    let input = fields(
        r#"{"token":"t","services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"https://there.test"}}}"#,
    );
    let sign = |input: &Fields, key: &Secret| {
        with(&[log(&history)], |resolver| {
            resolver.sign_plc_operation(&account, input, key, START + HOUR, &verify)
        })
    };
    let signed = sign(&input, &ROTATION).expect("an operation");
    let operation = json::write_compact(&signed["operation"]);
    let mut next = history.clone();
    let appended = next.append(fields(&operation), START + HOUR, NETWORK, &verify);
    appended.expect("a valid operation");
    let state = next.current().and_then(|last| last.state.clone());
    let state = state.expect("a state");
    assert_eq!(state.identity.host(), Some(&endpoint("https://there.test")));
    assert_eq!(state.identity.claimed_handle(), Some(&handle("tom.test")));

    for input in [
        r#"{"rotationKeys":["did:key:x"]}"#,
        r#"{"rotationKeys":[]}"#,
        r#"{"alsoKnownAs":"at://tom.test"}"#,
        r#"{"verificationMethods":{"atproto":1}}"#,
        r#"{"services":{"atproto_pds":{"type":"x"}}}"#,
    ] {
        let refused = sign(&fields(input), &ROTATION).expect_err("a refusal");
        assert_eq!(refused.name, "InvalidRequest", "{input}");
    }
}

#[test]
fn a_server_resolves_names_or_gives_the_error_of_the_lexicon() {
    let history = begin();
    let did = history.did();
    let state = history.current().and_then(|last| last.state.clone());
    let text = state.expect("a state").identity.to_document();
    let named = well_known("tom.test", 200, did.as_str());
    let found = document(did, 200, &text);
    let info = |name: &str| {
        let handle = Object::new().with("did", did.as_str()).with("handle", name);
        Value::Object(handle.with("didDoc", value(&text)))
    };

    let answer = with(std::slice::from_ref(&named), |resolver| {
        resolver.resolve_handle("tom.test")
    });
    assert_eq!(answer, Ok(value(&format!(r#"{{"did":"{did}"}}"#))));
    let answer = with(std::slice::from_ref(&found), |resolver| {
        resolver.resolve_did(did.as_str())
    });
    assert_eq!(answer, Ok(value(&format!(r#"{{"didDoc":{text}}}"#))));
    // A handle is looked up once, although the document must claim it too.
    for (identifier, exchanges, name) in [
        ("tom.test", vec![named.clone(), found.clone()], "tom.test"),
        (did.as_str(), vec![found.clone(), named], "tom.test"),
        (
            did.as_str(),
            vec![found.clone(), well_known("tom.test", 404, "")],
            "handle.invalid",
        ),
        // The account of this handle claims another one, which is confirmed.
        (
            "old.test",
            vec![
                well_known("old.test", 200, did.as_str()),
                found,
                well_known("tom.test", 200, did.as_str()),
            ],
            "tom.test",
        ),
    ] {
        let answer = with(&exchanges, |resolver| resolver.resolve_identity(identifier));
        assert_eq!(answer, Ok(info(name)), "{identifier}");
    }
    for (identifier, exchanges, status, name) in [
        (
            "tom.test",
            vec![well_known("tom.test", 404, "")],
            400,
            "HandleNotFound",
        ),
        (
            "tom.test",
            vec![well_known("tom.test", 500, "")],
            502,
            "UpstreamFailure",
        ),
        ("printer.local", vec![], 400, "HandleNotFound"),
        ("no handle", vec![], 400, "InvalidRequest"),
        ("did:key:z6Mk", vec![], 400, "InvalidRequest"),
        (
            did.as_str(),
            vec![document(did, 404, "")],
            400,
            "DidNotFound",
        ),
        (
            did.as_str(),
            vec![document(did, 410, "")],
            400,
            "DidDeactivated",
        ),
        (
            did.as_str(),
            vec![document(did, 200, "{}")],
            502,
            "UpstreamFailure",
        ),
    ] {
        let error = with(&exchanges, |resolver| resolver.resolve_identity(identifier));
        let error = error.expect_err("an error");
        assert_eq!((error.status, error.name), (status, name), "{identifier}");
        assert_eq!(value(&error.to_json())["error"], Value::from(name));
    }

    let output = local(&history).recommended_credentials();
    let expected = format!(
        r#"{{"rotationKeys":["did:key:{OWNER}","did:key:{SERVER}"],"alsoKnownAs":["at://tom.test"],
            "verificationMethods":{{"atproto":"did:key:{SERVER}"}},
            "services":{{"atproto_pds":{{"type":"AtprotoPersonalDataServer","endpoint":"{HERE}"}}}}}}"#
    );
    assert_eq!(output, value(&expected));
}

#[test]
fn an_event_makes_the_server_look_and_not_believe() {
    let history = begin();
    let did = history.did();
    let at = |host: &str| {
        let key = SigningKey(public(SERVER));
        Identity::describe(did.clone(), &handle("tom.test"), key, None, endpoint(host))
    };
    let (here, key) = (endpoint(HERE), SigningKey(public(SERVER)));
    let account = Account::new(at(HERE), AccountStatus::ACTIVE, 0);
    let event = fields(&format!(
        r#"{{"did":"{did}","seq":1,"handle":"evil.test"}}"#
    ));
    let named = well_known("tom.test", 200, did.as_str());
    let apply = |exchanges: &[String], kind: &str, event: &Fields, now: i64| {
        with(exchanges, |resolver| {
            let mut account = account.clone();
            let outcome = resolver.apply_event(&mut account, kind, event, now);
            (outcome, account.check_writer(&here, &key, 200, 1000))
        })
    };

    let confirmed = EventOutcome::Identity(Ok(Confirmation::Confirmed(handle("tom.test"))));
    let moved = document(did, 200, &at("https://there.test").to_document());
    let left = WriteRefusal::OtherHost(endpoint("https://there.test"));
    let outcome = apply(&[moved, named.clone()], "#identity", &event, 100);
    assert_eq!(outcome, (confirmed.clone(), Err(left)));
    let same = document(did, 200, &at(HERE).to_document());
    let outcome = apply(&[same.clone(), named.clone()], "#identity", &event, 100);
    assert_eq!(outcome, (confirmed.clone(), Ok(())));
    // Without an answer the event still says that the last document may be wrong. The same
    // holds if the clock went back.
    let (outcome, write) = apply(&[document(did, 503, "")], "#identity", &event, 100);
    let down = EventOutcome::Identity(Err(ResolveError::Status(503)));
    assert_eq!((outcome, write), (down, Err(WriteRefusal::Stale)));
    let outcome = apply(&[same, named], "#identity", &event, -5);
    assert_eq!(outcome, (confirmed, Err(WriteRefusal::Stale)));

    let stopped = fields(&format!(r#"{{"did":"{did}","active":false}}"#));
    let outcome = apply(&[], "#account", &stopped, 100);
    let inactive = Err(WriteRefusal::Inactive(None));
    assert_eq!(outcome, (EventOutcome::Status, inactive));
    let other = fields(r#"{"did":"did:web:cat.test","active":false}"#);
    for (kind, event) in [
        ("#account", &other),
        ("#identity", &other),
        ("#account", &event),
        ("#commit", &event),
    ] {
        assert_eq!(
            apply(&[], kind, event, 100),
            (EventOutcome::Ignored, Ok(()))
        );
    }
}
