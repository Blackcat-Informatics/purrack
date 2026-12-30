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
            ReadError::Status(ref response) if response.status().code() == 422
        ));
    });
}
