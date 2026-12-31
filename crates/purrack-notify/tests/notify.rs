// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notification messages and subscription refusals, from synthetic JSON-LD.

use purrack_notify::{
    COMMUNITY_SERVER_CONTEXT, CONTEXT, DecodeError, Features, Kind, Refusal, SubscriptionRequest,
    check_subscription, decode, read_description, read_subscription_response,
};

const UPDATE: &str = r#"{
  "@context": [
    "https://www.w3.org/ns/activitystreams",
    "https://www.w3.org/ns/solid/notifications-context/v1"
  ],
  "id": "urn:uuid:0f1e2d3c-0001",
  "type": "Update",
  "object": "https://pod.test/cat/notes/a",
  "state": "\"v2\"",
  "published": "2026-12-30T00:00:00Z"
}"#;

const ADD: &str = r#"{
  "@context": [
    "https://www.w3.org/ns/activitystreams",
    "https://www.w3.org/ns/solid/notifications-context/v1"
  ],
  "id": "urn:uuid:0f1e2d3c-0002",
  "type": "Add",
  "object": "https://pod.test/cat/notes/b",
  "target": "https://pod.test/cat/notes/",
  "published": "2026-12-30T00:01:00Z"
}"#;

const REMOVE: &str = r#"{
  "@context": [
    "https://www.w3.org/ns/activitystreams",
    "https://www.w3.org/ns/solid/notifications-context/v1"
  ],
  "id": "urn:uuid:0f1e2d3c-0003",
  "type": "Remove",
  "object": "https://pod.test/cat/notes/c",
  "state": "\"v9\"",
  "published": "2026-12-30T00:02:00Z"
}"#;

const CHANNEL: &str = "WebSocketChannel2023";

/// The body of a request for one topic.
fn body(channel: &str) -> String {
    format!(r#"{{"@context": "{CONTEXT}", "type": "{channel}", "topic": "https://pod.test/a"}}"#)
}

#[test]
fn three_synthetic_messages_decode_to_typed_events_with_their_object_and_state() {
    let update = decode(UPDATE).expect("an Update message");
    assert_eq!(update.kind, Kind::Update);
    assert_eq!(update.object, "https://pod.test/cat/notes/a");
    assert_eq!(update.state.as_deref(), Some("\"v2\""));
    assert_eq!(update.published, "2026-12-30T00:00:00Z");

    let add = decode(ADD).expect("an Add message");
    assert_eq!(add.kind, Kind::Add);
    assert_eq!(add.object, "https://pod.test/cat/notes/b");
    assert_eq!(add.targets, ["https://pod.test/cat/notes/"]);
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
    let without_time = r#"{"id": "urn:uuid:x", "type": "Update", "object": "https://pod.test/a"}"#;
    assert_eq!(
        decode(without_time),
        Err(DecodeError::Missing { field: "published" })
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
    let refusal = check_subscription("text/turtle", &body(CHANNEL), &[CHANNEL])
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
    let refusal = check_subscription("application/ld+json", &body("EmailChannel"), &[CHANNEL])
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
    assert!(
        check_subscription(
            "application/ld+json; charset=utf-8",
            &body(CHANNEL),
            &[CHANNEL]
        )
        .is_ok()
    );
    // The media type is checked before the channel, so a 415 is not reported as a 422.
    let both = check_subscription("text/turtle", &body("EmailChannel"), &[CHANNEL])
        .expect_err("refused for its media type");
    assert_eq!(both.status(), 415);
}

#[test]
fn a_message_with_several_types_needs_exactly_one_known_kind() {
    let message = |types: &str| UPDATE.replace("\"Update\"", types);
    let extended = decode(&message(r#"["Update", "https://pod.test/ns#Edit"]"#));
    assert_eq!(extended.map(|event| event.kind), Ok(Kind::Update));
    for types in [r#"["Update", "Delete"]"#, r#"["https://pod.test/ns#Edit"]"#] {
        let refused = decode(&message(types));
        assert!(matches!(refused, Err(DecodeError::UnknownKind { .. })));
    }
}

#[test]
fn a_profile_must_name_the_context_among_its_uris() {
    let check = |content_type: &str| {
        check_subscription(content_type, &body(CHANNEL), &[CHANNEL]).map(|_| ())
    };
    assert_eq!(
        check(&format!("application/ld+json; profile=\"{CONTEXT}\"")),
        Ok(())
    );
    // JSON-LD gives profile as a list, so a supported URI in it satisfies the request.
    let list = format!(
        "application/ld+json; profile=\"http://www.w3.org/ns/json-ld#compacted {CONTEXT}\""
    );
    assert_eq!(check(&list), Ok(()));
    // A list without the context is refused, even when it names one other URI.
    let refusal = check("application/ld+json; profile=\"https://pod.test/other\"")
        .expect_err("an unknown profile");
    assert_eq!(refusal.status(), 415);
    let mixed_unknown =
        check("application/ld+json; profile=\"https://pod.test/a https://pod.test/b\"")
            .expect_err("no known profile in the list");
    assert_eq!(mixed_unknown.status(), 415);
    // A backslash escapes a quote, so it neither ends the string nor hides what follows.
    let hidden = check(r#"application/ld+json; note="\""; profile="https://pod.test/bad""#);
    assert_eq!(hidden.expect_err("a bad profile").status(), 415);
    assert!(check(r#"application/ld+json; note="a\"; profile=b""#).is_ok());
    let escaped = CONTEXT.replace('/', r"\/");
    assert!(check(&format!("application/ld+json; profile=\"{escaped}\"")).is_ok());
    let open = check(&format!("application/ld+json; profile=\"{CONTEXT}"));
    assert_eq!(open.expect_err("an open string").status(), 415);
    let twice = format!("application/ld+json; profile=\"{CONTEXT}\"; profile=other");
    assert_eq!(check(&twice).expect_err("a second profile").status(), 415);
    // A quoted semicolon does not start a new parameter, and other parameters are ignored.
    assert_eq!(check("application/ld+json; note=\"x; profile=y\""), Ok(()));
}

const DESCRIPTION: &str = r#"{
  "@context": "https://www.w3.org/ns/solid/notifications-context/v1",
  "id": "https://pod.test/cat/notes/a.meta",
  "subscription": [
    {
      "id": "https://pod.test/subscribe/socket",
      "channelType": "WebSocketChannel2023",
      "feature": ["endAt", "rate"]
    },
    { "id": "https://pod.test/subscribe/hook", "channelType": "WebhookChannel2023" }
  ],
  "channel": {
    "id": "https://pod.test/channels/public",
    "type": "WebSocketChannel2023",
    "topic": "https://pod.test/cat/notes/a",
    "receiveFrom": "wss://pod.test/channels/public"
  }
}"#;

#[test]
fn a_description_yields_its_services_with_their_types_and_its_channels() {
    let description = read_description(DESCRIPTION).expect("a description");
    let services: Vec<_> = description
        .services
        .iter()
        .map(|service| (service.id.as_str(), service.channel_type.as_str()))
        .collect();
    assert_eq!(
        services,
        [
            ("https://pod.test/subscribe/socket", "WebSocketChannel2023"),
            ("https://pod.test/subscribe/hook", "WebhookChannel2023"),
        ]
    );
    assert_eq!(description.services[0].features, ["endAt", "rate"]);
    assert_eq!(
        description.channels[0].receive_from.as_deref(),
        Some("wss://pod.test/channels/public")
    );
    let foreign = DESCRIPTION.replace(CONTEXT, "https://pod.test/context");
    assert_eq!(read_description(&foreign), Err(DecodeError::UnknownContext));
}

#[test]
fn a_subscription_for_one_topic_returns_the_channel_that_was_requested() {
    let mut request = SubscriptionRequest {
        channel_type: CHANNEL.to_owned(),
        topics: vec!["https://pod.test/cat/notes/a".to_owned()],
        send_to: None,
        features: Features {
            rate: Some("PT1M".to_owned()),
            ..Features::default()
        },
    };
    let body = request.to_json().expect("a request with a topic");
    let expected = format!(
        r#"{{"@context": ["{CONTEXT}"], "type": "{CHANNEL}", "rate": "PT1M",
          "topic": ["https://pod.test/cat/notes/a"]}}"#
    );
    let read = |text: &str| purrdf_lex::json::read(text).expect("JSON");
    assert_eq!(read(&body), read(&expected));

    let response = |topic: &str, kind: &str| {
        format!(
            r#"{{"@context": ["{CONTEXT}"], "id": "https://pod.test/channels/7", "type": "{kind}",
              "topic": "{topic}", "receiveFrom": "wss://pod.test/channels/7", "rate": "PT5M"}}"#
        )
    };
    let read = |topic, kind| read_subscription_response(&response(topic, kind), &request);
    let channel = read("https://pod.test/cat/notes/a", CHANNEL).expect("the channel");
    assert_eq!(channel.id, "https://pod.test/channels/7");
    let shown = format!("{channel:?}");
    assert!(!shown.contains("channels/7"), "{shown}");
    assert_eq!(channel.features.rate.as_deref(), Some("PT5M"));
    assert_eq!(
        read("https://pod.test/cat/notes/b", CHANNEL),
        Err(DecodeError::NotRequested { field: "topic" })
    );
    assert_eq!(
        read("https://pod.test/cat/notes/a", "WebhookChannel2023"),
        Err(DecodeError::NotRequested { field: "type" })
    );

    request.topics.clear();
    assert_eq!(
        request.to_json(),
        Err(DecodeError::Missing { field: "topic" })
    );
}

#[test]
fn a_request_is_read_with_all_its_members_and_written_the_same() {
    let text = format!(
        r#"{{"@context": ["{CONTEXT}"], "type": "WebhookChannel2023",
          "topic": ["https://pod.test/a", "https://pod.test/b"],
          "sendTo": "https://hook.test/in", "startAt": "2027-01-01T00:00:00Z",
          "endAt": "2027-01-02T00:00:00Z", "state": "s1", "rate": "PT1M",
          "accept": "text/turtle"}}"#
    );
    let read =
        |text: &str| check_subscription("application/ld+json", text, &["WebhookChannel2023"]);
    let expected = SubscriptionRequest {
        channel_type: "WebhookChannel2023".to_owned(),
        topics: vec![
            "https://pod.test/a".to_owned(),
            "https://pod.test/b".to_owned(),
        ],
        send_to: Some("https://hook.test/in".to_owned()),
        features: Features {
            start_at: Some("2027-01-01T00:00:00Z".to_owned()),
            end_at: Some("2027-01-02T00:00:00Z".to_owned()),
            state: Some("s1".to_owned()),
            rate: Some("PT1M".to_owned()),
            accept: Some("text/turtle".to_owned()),
        },
    };
    assert_eq!(read(&text), Ok(expected.clone()));
    assert_eq!(read(&expected.to_json().expect("a body")), Ok(expected));
}

#[test]
fn a_body_with_an_unknown_context_or_without_a_topic_is_refused_with_422() {
    let refusal = |text: &str| {
        let refusal =
            check_subscription("application/ld+json", text, &[CHANNEL]).expect_err("a refusal");
        assert_eq!(refusal.status(), 422);
        refusal
    };
    let quoted = format!("\"{CONTEXT}\"");
    let unknown = Refusal::UnprocessableBody {
        cause: DecodeError::UnknownContext,
    };
    for context in [
        "\"https://pod.test/context\"".to_owned(),
        format!("[{quoted}, \"https://pod.test/context\"]"),
        format!("[{quoted}, {{\"topic\": \"https://pod.test/other\"}}]"),
        "[]".to_owned(),
    ] {
        let text = body(CHANNEL).replace(&quoted, &context);
        assert_eq!(refusal(&text), unknown, "{context}");
    }
    let no_topic = body(CHANNEL).replace("\"topic\"", "\"about\"");
    assert_eq!(
        refusal(&no_topic),
        Refusal::UnprocessableBody {
            cause: DecodeError::Missing { field: "topic" }
        }
    );
    refusal("not json");
}

#[test]
fn every_kind_and_every_target_is_read() {
    for (name, expected) in [("Create", Kind::Create), ("Delete", Kind::Delete)] {
        let text = UPDATE.replace("\"Update\"", &format!("[\"{name}\", \"{name}\"]"));
        assert_eq!(decode(&text).map(|event| event.kind), Ok(expected));
    }
    let single = "\"https://pod.test/cat/notes/\"";
    let several = ADD.replace(single, r#"["https://pod.test/x/", "https://pod.test/y/"]"#);
    let targets = decode(&several).expect("two targets").targets;
    assert_eq!(targets, ["https://pod.test/x/", "https://pod.test/y/"]);
    assert_eq!(
        decode(&ADD.replace(single, "7")),
        Err(DecodeError::NotText { field: "target" })
    );
    let null = decode(&ADD.replace(single, "null")).expect("null is an absent member");
    assert_eq!(null.targets, [] as [String; 0]);
}

#[test]
fn a_repeated_member_is_refused_at_every_level() {
    let repeated = |field: &str| DecodeError::Repeated {
        field: field.to_owned(),
    };
    let object = "\"object\": \"https://pod.test/cat/notes/a\",";
    let message = UPDATE.replace(object, &format!("{object} {object}"));
    assert_eq!(decode(&message), Err(repeated("object")));

    let topic = "\"topic\": \"https://pod.test/cat/notes/a\",";
    let description = DESCRIPTION.replace(topic, &format!("{topic} {topic}"));
    assert_eq!(read_description(&description), Err(repeated("topic")));

    let context = format!("\"@context\": \"{CONTEXT}\",");
    let foreign = format!("{context} \"@context\": \"https://pod.test/context\",");
    let request = body(CHANNEL).replace(&context, &foreign);
    let refusal = check_subscription("application/ld+json", &request, &[CHANNEL]);
    assert_eq!(
        refusal,
        Err(Refusal::UnprocessableBody {
            cause: repeated("@context")
        })
    );
}

#[test]
fn a_description_with_an_incomplete_record_is_refused() {
    for (member, renamed, field) in [
        ("\"id\": \"https://pod.test/cat/notes/a.meta\"", "id", "id"),
        (
            "\"channelType\": \"WebhookChannel2023\"",
            "channelType",
            "channelType",
        ),
        (
            "\"topic\": \"https://pod.test/cat/notes/a\"",
            "topic",
            "topic",
        ),
    ] {
        assert_eq!(DESCRIPTION.matches(member).count(), 1, "{member}");
        let without = member.replacen(renamed, "other", 1);
        assert_eq!(
            read_description(&DESCRIPTION.replace(member, &without)),
            Err(DecodeError::Missing { field })
        );
    }
    // JSON-LD treats an array of one value as that value.
    let list = DESCRIPTION.replace(
        "\"type\": \"WebSocketChannel2023\"",
        "\"type\": [\"WebSocketChannel2023\"]",
    );
    assert_eq!(read_description(&list), read_description(DESCRIPTION));
}

#[test]
fn a_content_type_with_invalid_parameters_is_refused_with_415() {
    let check = |content_type: &str| check_subscription(content_type, &body(CHANNEL), &[CHANNEL]);
    for content_type in [
        "\"application/ld+json\"".to_owned(),
        "application/ld+json; profile =\"https://pod.test/bad\"".to_owned(),
        format!("application/ld+json; profile=\"{CONTEXT}\" , text/turtle"),
        "application/ld+json; charset".to_owned(),
        "application/ld+json; note=\"a\nb\"".to_owned(),
        "\u{a0}application/ld+json".to_owned(),
        format!("application/ld+json; profile={CONTEXT}"),
        "application/ld+json; note=\"a\\".to_owned(),
    ] {
        let refusal = check(&content_type).expect_err(&content_type);
        assert_eq!(refusal.status(), 415, "{content_type}");
    }
    // A semicolon can stand without a parameter.
    for content_type in [
        "application/ld+json;",
        "application/ld+json ; ; charset=utf-8 ",
    ] {
        assert!(check(content_type).is_ok(), "{content_type}");
    }
}

#[test]
fn an_identifier_in_an_array_is_refused() {
    let listed = UPDATE.replace("\"urn:uuid:0f1e2d3c-0001\"", "[\"urn:uuid:0f1e2d3c-0001\"]");
    assert_eq!(decode(&listed), Err(DecodeError::NotText { field: "id" }));
}

#[test]
fn a_subscription_response_in_another_context_is_refused() {
    let request = SubscriptionRequest {
        channel_type: CHANNEL.to_owned(),
        topics: vec!["https://pod.test/a".to_owned()],
        send_to: None,
        features: Features::default(),
    };
    let response = body(CHANNEL).replacen('{', "{\"id\": \"https://pod.test/channels/1\", ", 1);
    assert!(read_subscription_response(&response, &request).is_ok());
    let foreign = response.replace(CONTEXT, "https://pod.test/context");
    assert_eq!(
        read_subscription_response(&foreign, &request),
        Err(DecodeError::UnknownContext)
    );
}

#[test]
fn a_request_in_the_context_and_with_the_full_names_of_community_server_is_accepted() {
    let full = "http://www.w3.org/ns/solid/notifications#WebSocketChannel2023";
    let theirs = body(full).replace(CONTEXT, COMMUNITY_SERVER_CONTEXT);
    for offer in [CHANNEL, full] {
        let request = check_subscription("application/ld+json", &theirs, &[offer]);
        assert_eq!(request.expect("a request").channel_type, CHANNEL);
    }
    let near = theirs.replace(
        COMMUNITY_SERVER_CONTEXT,
        "https://www.w3.org/ns/solid/notification/v2",
    );
    assert!(matches!(
        check_subscription("application/ld+json", &near, &[CHANNEL]),
        Err(Refusal::UnprocessableBody {
            cause: DecodeError::UnknownContext
        })
    ));
}
