// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notifications through the client, over recorded exchanges of a synthetic pod.

use std::cell::RefCell;

use purrack_exchange::{Clock, Unavailable, UnixTime};
use purrack_notify::{
    Connection, Connector, DecodeError, Features, Kind, SubscriptionRequest, Unconnected,
};
use purrack_solid::{Client, ReadError};
use purrack_testkit::Replay;

const CHANNEL: &str = "WebSocketChannel2023";

/// A clock that stands still.
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(0))
    }
}

/// Run `test` over a file, and check that it sent exactly the recorded requests.
#[expect(clippy::expect_used, reason = "a broken file must stop the test")]
fn with(file: &str, test: impl FnOnce(Client<&Replay, Still>)) {
    let replay = Replay::from_json(file).expect("a file of exchanges");
    test(Client::new(&replay, Still));
    assert_eq!(replay.finish(), Ok(()));
}

fn request(topic: &str) -> SubscriptionRequest {
    SubscriptionRequest {
        channel_type: CHANNEL.to_owned(),
        topics: vec![topic.to_owned()],
        send_to: None,
        features: Features::default(),
    }
}

#[test]
fn a_description_gives_the_service_that_creates_the_channel_and_the_channel_is_read() {
    with(include_str!("pod/notify.json"), |client| {
        let descriptions = client
            .notification_descriptions("https://pod.test/cat/")
            .expect("the descriptions");
        assert_eq!(descriptions.len(), 1);
        let services: Vec<_> = descriptions[0]
            .services
            .iter()
            .map(|service| (service.id.as_str(), service.channel_type.as_str()))
            .collect();
        assert_eq!(services, [("https://pod.test/subscribe/socket", CHANNEL)]);

        let channel = client
            .subscribe(
                &descriptions[0].services[0].id,
                &request("https://pod.test/cat/notes/a"),
            )
            .expect("the channel");
        assert_eq!(channel.id, "https://pod.test/channels/7");
        assert_eq!(channel.topics, ["https://pod.test/cat/notes/a"]);
        assert_eq!(
            channel.receive_from.as_deref(),
            Some("wss://pod.test/channels/7")
        );

        // A delivery to the inbox is a POST whose answer is a success.
        let delivered = client
            .post_to_inbox(
                "https://pod.test/cat/inbox/",
                "text/turtle",
                b"<> <https://pod.test/p> <https://pod.test/o> .\n",
            )
            .expect("the delivery");
        assert_eq!(delivered.url(), "https://pod.test/cat/inbox/");
    });
}

#[test]
fn a_storage_description_is_read_beside_a_describedby_target_of_another_context() {
    // One target is named by both links and read once. The ordinary description is passed
    // over, and the storage's description gives its own service.
    with(include_str!("pod/notify-discovery.json"), |client| {
        let descriptions = client
            .notification_descriptions("https://pod.test/cat/")
            .expect("the descriptions");
        let services: Vec<_> = descriptions
            .iter()
            .flat_map(|description| description.services.iter())
            .map(|service| service.id.as_str())
            .collect();
        assert_eq!(
            services,
            [
                "https://pod.test/subscribe/socket",
                "https://pod.test/subscribe/hook"
            ]
        );
    });
}

#[test]
fn a_target_that_is_no_notification_description_is_passed_over_and_a_malformed_link_is_an_error() {
    with(include_str!("pod/notify-refused.json"), |client| {
        // Turtle is not a notification description read as JSON-LD, so it is passed over.
        let passed_over = client
            .notification_descriptions("https://pod.test/cat/plain")
            .expect("a resource whose only target is no description");
        assert_eq!(passed_over, []);

        // A malformed line of `Link`, with no target named, is not an absence of descriptions.
        let malformed = client
            .notification_descriptions("https://pod.test/cat/broken")
            .expect_err("a malformed Link line");
        assert!(matches!(malformed, ReadError::LinkField { .. }));

        // A target that is passed over does not hide a malformed line beside it.
        let hidden = client
            .notification_descriptions("https://pod.test/cat/mixed")
            .expect_err("a malformed Link line beside an ordinary description");
        assert!(matches!(hidden, ReadError::LinkField { .. }));

        // A refusal keeps the code that the service gave, in its status error.
        let refusal = client
            .subscribe(
                "https://pod.test/subscribe/hook",
                &request("https://pod.test/cat/notes/a"),
            )
            .expect_err("a channel type that the service does not offer");
        assert!(matches!(
            refusal,
            ReadError::Status(ref response) if response.status() == 422
        ));
    });
}

/// A host whose one connection gives the messages of a recording and then closes.
struct Recorded(RefCell<Vec<String>>);

struct Socket(std::vec::IntoIter<String>);

impl Connector for Recorded {
    type Connection = Socket;

    fn connect(&self, _: &str) -> Result<Socket, Unconnected> {
        Ok(Socket(self.0.take().into_iter()))
    }
}

impl Connection for Socket {
    fn receive(&mut self) -> Result<Option<String>, String> {
        Ok(self.0.next())
    }
}

/// The channel was made before the resource existed, so its first message is a `Create`.
#[test]
fn a_recorded_create_message_of_community_solid_server_is_read_from_its_channel() {
    const NOTE: &str = "https://pod.test/notes/b";
    const SERVICE: &str = "https://pod.test/.notifications/WebSocketChannel2023/";
    let file = include_str!("pod/notify-community-server-create.json");
    with(file, |client| {
        let channel = client.subscribe(SERVICE, &request(NOTE));
        let channel = channel.expect("the channel");
        assert_eq!(channel.topics, [NOTE]);

        let recording = purrdf_lex::json::read(file).expect("JSON");
        let messages = recording.get("messages").and_then(|list| list.as_array());
        let messages = messages.expect("the messages").iter();
        let messages = messages.map(|text| text.as_str().expect("a text").to_owned());
        let host = Recorded(RefCell::new(messages.collect()));
        let events: Vec<_> = channel.connect(&host).expect("a connection").collect();
        let [Ok(event)] = events.as_slice() else {
            panic!("one event: {events:?}");
        };
        assert_eq!(event.kind, Kind::Create);
        assert_eq!(event.object, NOTE);
        assert_eq!(event.state.as_deref(), Some("\"1798737219162-text/plain\""));
    });
}

#[test]
fn a_recording_of_community_solid_server_runs_from_discovery_to_its_messages() {
    const NOTE: &str = "https://pod.test/notes/a";
    const SERVICE: &str = "https://pod.test/.notifications/WebSocketChannel2023/";
    let file = include_str!("pod/notify-community-server.json");
    with(file, |client| {
        // The storage description is expanded JSON-LD. The `describedby` target is RDF about
        // the note, and is no notification description.
        let descriptions = client.notification_descriptions(NOTE);
        let descriptions = descriptions.expect("the descriptions");
        assert_eq!(descriptions.len(), 1);
        assert_eq!(descriptions[0].id, "https://pod.test/");
        let services = descriptions[0].services.iter();
        let services: Vec<_> = services
            .map(|service| (service.id.as_str(), service.channel_type.as_str()))
            .collect();
        let hook = "https://pod.test/.notifications/WebhookChannel2023/";
        assert_eq!(services, [(SERVICE, CHANNEL), (hook, "WebhookChannel2023")]);
        assert_eq!(
            descriptions[0].services[0].features,
            ["accept", "endAt", "rate", "startAt", "state"]
        );

        // The answer has the context of the server, and the full IRI of the type.
        let channel = client.subscribe(SERVICE, &request(NOTE));
        let channel = channel.expect("the channel");
        assert_eq!(channel.channel_type, CHANNEL);

        let recording = purrdf_lex::json::read(file).expect("JSON");
        let messages = recording.get("messages").and_then(|list| list.as_array());
        let messages = messages.expect("the messages").iter();
        let messages = messages.map(|text| text.as_str().expect("a text").to_owned());
        let host = Recorded(RefCell::new(messages.collect()));
        let events = channel.connect(&host).expect("a connection");
        let events: Vec<_> = events
            .map(|event| event.map(|event| (event.kind, event.object, event.state.is_some())))
            .collect();
        assert_eq!(
            events,
            [
                Ok((Kind::Update, NOTE.to_owned(), true)),
                Ok((Kind::Delete, NOTE.to_owned(), false)),
            ]
        );

        let hook = SubscriptionRequest {
            channel_type: "WebhookChannel2023".to_owned(),
            ..request(NOTE)
        };
        let refusal = client.subscribe(SERVICE, &hook).expect_err("a refusal");
        assert!(matches!(
            refusal,
            ReadError::Status(ref response) if response.status() == 422
        ));
    });
}

#[test]
fn a_description_in_expanded_json_ld_gives_its_channels_and_needs_the_type_of_a_service() {
    with(include_str!("pod/notify-expanded.json"), |client| {
        let descriptions = client.notification_descriptions("https://pod.test/open");
        let descriptions = descriptions.expect("the descriptions");
        let channel = &descriptions[0].channels[0];
        assert_eq!(channel.id, "https://pod.test/channels/1");
        assert_eq!(channel.channel_type, CHANNEL);
        assert_eq!(channel.topics, ["https://pod.test/open"]);
        assert_eq!(channel.receive_from.as_deref(), Some("wss://pod.test/1"));
        assert_eq!(channel.features.rate.as_deref(), Some("PT1M"));

        let untyped = client.notification_descriptions("https://pod.test/untyped");
        assert!(matches!(untyped, Err(ReadError::Notification { .. })));
    });
}

#[test]
fn a_description_with_a_fault_is_refused_and_one_in_another_context_is_passed_over() {
    with(include_str!("pod/notify-variants.json"), |client| {
        let read =
            |name: &str| client.notification_descriptions(&format!("https://pod.test/{name}"));
        let refused = |name: &str, field: &'static str| {
            let outcome = read(name);
            matches!(
                outcome,
                Err(ReadError::Notification { ref error, .. })
                    if matches!(**error, DecodeError::NotText { field: f } | DecodeError::Missing { field: f } if f == field)
            )
        };
        // A service that is not an IRI, or a blank node where an identifier is needed.
        assert!(matches!(read("p_badid"), Err(ReadError::Document { .. })));
        assert!(matches!(read("p_numid"), Err(ReadError::Document { .. })));
        assert!(refused("p_blankservice", "id"));
        assert!(matches!(
            read("p_badtype"),
            Err(ReadError::Notification { .. })
        ));
        // Two channel types, and a literal where a channel type is an IRI.
        assert!(refused("p_twotypes", "channelType"));
        assert!(refused("p_literaltype", "channelType"));
        // A blank node where an IRI is required, in a channel and in its topics.
        assert!(refused("p_blankreceive", "receiveFrom"));
        assert!(refused("p_blanktopic", "topic"));
        // An expanded description whose slashes are escaped is still read.
        let escaped = read("p_escaped").expect("the escaped description");
        assert_eq!(escaped[0].services.len(), 1);
        // A document with a context that this crate does not load is passed over, even when
        // its text names the notifications namespace.
        assert_eq!(read("p_schemaclaim").expect("passed over"), []);
        // An inline context needs no loading, so the description is read, not passed over.
        let inline = read("p_inline").expect("the inline description");
        assert_eq!(inline[0].services[0].channel_type, "WebSocketChannel2023");
        // A root array whose item names a remote context is passed over, not an error.
        assert_eq!(read("p_rootarray").expect("passed over"), []);
        // A remote context in a nested node makes the document another one, not an error.
        assert_eq!(read("p_nested").expect("passed over"), []);
        // An inline context that imports a remote one needs that one loaded.
        assert_eq!(read("p_import").expect("passed over"), []);
        // The data of a JSON literal is no context, so the description is read.
        let literal = read("p_jsonliteral").expect("the description with a literal");
        assert_eq!(literal[0].services.len(), 1);
        // Turtle is not JSON-LD, so the media type passes it over before any reader.
        assert_eq!(read("p_plain").expect("passed over"), []);
    });
}
