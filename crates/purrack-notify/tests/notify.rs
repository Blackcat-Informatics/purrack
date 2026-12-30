// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notification messages and subscription refusals, from synthetic recorded JSON-LD.

use purrack_notify::{DecodeError, Kind, Refusal, check_subscription, decode};

const UPDATE: &str = r#"{
  "@context": ["https://www.w3.org/ns/activitystreams"],
  "id": "urn:uuid:0f1e2d3c-0001",
  "type": "Update",
  "object": "https://pod.test/cat/notes/a",
  "state": "\"v2\"",
  "published": "2026-12-30T00:00:00Z"
}"#;

const ADD: &str = r#"{
  "@context": ["https://www.w3.org/ns/activitystreams"],
  "id": "urn:uuid:0f1e2d3c-0002",
  "type": "Add",
  "object": "https://pod.test/cat/notes/b",
  "published": "2026-12-30T00:01:00Z"
}"#;

const REMOVE: &str = r#"{
  "@context": ["https://www.w3.org/ns/activitystreams"],
  "id": "urn:uuid:0f1e2d3c-0003",
  "type": "Remove",
  "object": "https://pod.test/cat/notes/c",
  "state": "\"v9\"",
  "published": "2026-12-30T00:02:00Z"
}"#;

const CHANNEL: &str = "WebSocketChannel2023";

#[test]
fn three_recorded_messages_decode_to_typed_events_with_their_object_and_state() {
    let update = decode(UPDATE).expect("an Update message");
    assert_eq!(update.kind, Kind::Update);
    assert_eq!(update.object, "https://pod.test/cat/notes/a");
    assert_eq!(update.state.as_deref(), Some("\"v2\""));

    let add = decode(ADD).expect("an Add message");
    assert_eq!(add.kind, Kind::Add);
    assert_eq!(add.object, "https://pod.test/cat/notes/b");
    assert_eq!(add.state, None, "a message without a state has none");

    let remove = decode(REMOVE).expect("a Remove message");
    assert_eq!(remove.kind, Kind::Remove);
    assert_eq!(remove.object, "https://pod.test/cat/notes/c");
    assert_eq!(remove.state.as_deref(), Some("\"v9\""));
}

#[test]
fn a_message_that_is_not_one_document_or_lacks_a_required_member_is_a_typed_error() {
    assert!(matches!(
        decode("{ not json"),
        Err(DecodeError::NotJson { .. })
    ));
    let without_object = r#"{"id": "urn:uuid:x", "type": "Update"}"#;
    assert_eq!(
        decode(without_object),
        Err(DecodeError::Missing { field: "object" })
    );
    let numeric_id = r#"{"id": 7, "type": "Update", "object": "https://pod.test/a"}"#;
    assert_eq!(
        decode(numeric_id),
        Err(DecodeError::NotText { field: "id" })
    );
    let unknown = r#"{"id": "urn:uuid:x", "type": "Flush", "object": "https://pod.test/a"}"#;
    assert_eq!(
        decode(unknown),
        Err(DecodeError::UnknownKind {
            kind: "Flush".to_owned()
        })
    );
}

#[test]
fn a_subscription_with_a_media_type_other_than_json_ld_is_refused_with_415() {
    let refusal = check_subscription("text/turtle", CHANNEL, &[CHANNEL])
        .expect_err("Turtle is not a subscription body");
    assert_eq!(refusal.status(), 415);
    assert_eq!(
        refusal,
        Refusal::UnsupportedMediaType {
            media_type: "text/turtle".to_owned()
        }
    );
}

#[test]
fn a_channel_type_the_server_does_not_offer_is_refused_with_422() {
    let refusal = check_subscription("application/ld+json", "EmailChannel", &[CHANNEL])
        .expect_err("the server does not offer that channel");
    assert_eq!(refusal.status(), 422);
    assert_eq!(
        refusal,
        Refusal::UnsupportedChannel {
            channel: "EmailChannel".to_owned()
        }
    );
}

#[test]
fn a_json_ld_subscription_for_an_offered_channel_is_accepted_with_its_parameters_ignored() {
    assert_eq!(
        check_subscription("application/ld+json; charset=utf-8", CHANNEL, &[CHANNEL]),
        Ok(())
    );
    // The media type is checked before the channel, so a 415 is not reported as a 422.
    let both = check_subscription("text/turtle", "EmailChannel", &[CHANNEL])
        .expect_err("refused for its media type");
    assert_eq!(both.status(), 415);
}
