// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notifications through the client, over recorded exchanges of a synthetic pod.

use purrack_notify::{Features, SubscriptionRequest};
use purrack_solid::{Client, ReadError};
use purrack_testkit::Replay;

const CHANNEL: &str = "WebSocketChannel2023";

/// Run `test` over a file, and check that it sent exactly the recorded requests.
#[expect(clippy::expect_used, reason = "a broken file must stop the test")]
fn with(file: &str, test: impl FnOnce(Client<&Replay>)) {
    let replay = Replay::from_json(file).expect("a file of exchanges");
    test(Client::new(&replay));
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
fn a_description_of_another_media_type_and_a_refused_subscription_are_typed_errors() {
    with(include_str!("pod/notify-refused.json"), |client| {
        // A description is read only as JSON-LD.
        let error = client
            .notification_descriptions("https://pod.test/cat/plain")
            .expect_err("a description that is not JSON-LD");
        assert!(matches!(error, ReadError::NotJsonLd { .. }));

        // A refusal keeps the code that the service gave, in its status error.
        let refusal = client
            .subscribe(
                "https://pod.test/subscribe/hook",
                &request("https://pod.test/cat/notes/a"),
            )
            .expect_err("a channel type that the service does not offer");
        assert!(matches!(
            refusal,
            ReadError::Status(ref response) if response.status().code() == 422
        ));
    });
}
