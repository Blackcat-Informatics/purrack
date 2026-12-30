// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The connection of a channel, over a host that gives prepared messages.

use std::cell::RefCell;
use std::collections::VecDeque;

use purrack_notify::{
    Channel, ConnectError, Connection, Connector, DecodeError, Features, Kind, ReceiveError,
    Unconnected,
};

const URL: &str = "wss://pod.test/channels/7?auth=k";
const UPDATE: &str = r#"{"id": "urn:m:1", "type": "Update", "object": "https://pod.test/a", "published": "2026-12-30T00:00:00Z"}"#;

type Step = Result<Option<String>, String>;

/// A host that gives `steps` once, and keeps the URLs it was asked for.
struct Host {
    asked: RefCell<Vec<String>>,
    answer: Result<Vec<Step>, Unconnected>,
}

impl Host {
    fn new(answer: Result<Vec<Step>, Unconnected>) -> Self {
        let asked = RefCell::default();
        Self { asked, answer }
    }
}

struct Script(VecDeque<Step>);

impl Connection for Script {
    fn receive(&mut self) -> Step {
        self.0
            .pop_front()
            .unwrap_or_else(|| Err("read after the end".to_owned()))
    }
}

impl Connector for Host {
    type Connection = Script;

    fn connect(&self, url: &str) -> Result<Script, Unconnected> {
        self.asked.borrow_mut().push(url.to_owned());
        self.answer.clone().map(|steps| Script(steps.into()))
    }
}

fn channel(channel_type: &str, receive_from: Option<&str>) -> Channel {
    Channel {
        id: "https://pod.test/channels/7".to_owned(),
        channel_type: channel_type.to_owned(),
        topics: vec!["https://pod.test/a".to_owned()],
        receive_from: receive_from.map(str::to_owned),
        send_to: None,
        sender: None,
        features: Features::default(),
    }
}

#[test]
fn a_bad_message_is_reported_and_the_messages_after_it_are_read_until_the_close() {
    let host = Host::new(Ok(vec![
        Ok(Some(UPDATE.to_owned())),
        Ok(Some("{}".to_owned())),
        Ok(Some(UPDATE.to_owned())),
        Ok(None),
    ]));
    let mut events = channel("WebSocketChannel2023", Some(URL))
        .connect(&host)
        .expect("a connection");
    assert_eq!(*host.asked.borrow(), [URL]);
    let kind = |item: Option<Result<purrack_notify::Event, ReceiveError>>| {
        item.map(|event| event.map(|event| event.kind))
    };
    assert_eq!(kind(events.next()), Some(Ok(Kind::Update)));
    let missing = DecodeError::Missing { field: "type" };
    assert_eq!(
        kind(events.next()),
        Some(Err(ReceiveError::Message(missing)))
    );
    assert_eq!(kind(events.next()), Some(Ok(Kind::Update)));
    assert_eq!(kind(events.next()), None);
    // The connection is not read after its end.
    assert_eq!(kind(events.next()), None);
}

#[test]
fn a_failed_connection_is_the_last_item_and_no_regular_end() {
    let host = Host::new(Ok(vec![
        Ok(Some(UPDATE.to_owned())),
        Err("reset".to_owned()),
    ]));
    let events = channel("WebSocketChannel2023", Some(URL)).connect(&host);
    let items: Vec<_> = events.expect("a connection").collect();
    assert_eq!(items.len(), 2);
    assert!(items[0].is_ok());
    let reason = "reset".to_owned();
    assert_eq!(items[1], Err(ReceiveError::Connection { reason }));
}

#[test]
fn the_host_is_asked_only_for_a_web_socket_channel_with_a_wss_address() {
    let host = Host::new(Ok(Vec::new()));
    let hook = channel("WebhookChannel2023", Some(URL)).connect(&host);
    assert_eq!(
        hook.err(),
        Some(ConnectError::ChannelType {
            channel_type: "WebhookChannel2023".to_owned()
        })
    );
    for address in [
        None,
        Some("ws://pod.test/channels/7"),
        Some("https://pod.test/channels/7"),
        Some("wss://"),
        Some("wss://:443/"),
        Some("wss://user:pass@pod.test/"),
        Some("wss://pod.test/#a"),
        Some("wss://pod.test/a b"),
    ] {
        let refused = channel("WebSocketChannel2023", address).connect(&host);
        assert_eq!(refused.err(), Some(ConnectError::Address), "{address:?}");
    }
    assert!(host.asked.borrow().is_empty());
}

#[test]
fn a_host_that_cannot_connect_is_asked_once_and_its_refusal_is_kept() {
    let refused = Unconnected::Refused {
        reason: "status 403".to_owned(),
    };
    for refusal in [refused, Unconnected::NoClock] {
        let host = Host::new(Err(refusal.clone()));
        let answer = channel("WebSocketChannel2023", Some(URL)).connect(&host);
        assert_eq!(answer.err(), Some(ConnectError::Host(refusal)));
        assert_eq!(host.asked.borrow().len(), 1);
    }
}
