<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-notify

The documents of the Solid Notifications Protocol: descriptions, subscriptions and messages.
The crate reads and writes text, and a caller carries it over its own exchange.

- [`read_description`] reads a description resource into its subscription services, each with
  its channel type and features, and its existing channels.
- [`SubscriptionRequest::to_json`] writes the body of a subscription request.
  [`read_subscription_response`] reads the channel that the service created, and refuses one
  with another type or without a requested topic. [`read_channel`] reads any channel.
- [`decode`] reads a notification message into an [`Event`]. `id`, `type`, `object` and
  `published` are required, and `state` and `target` are read when present. The types must
  name exactly one of `Create`, `Update`, `Delete`, `Add` and `Remove`.
- [`check_subscription`] reads a request as a server does. It refuses with a 415 a media type
  other than `application/ld+json`, or a `profile` list without the context of the protocol.
  It refuses with a 422 a body that it cannot process, including one with an unknown context,
  and a channel type that the server does not offer. The 415 checks come first.

## The connection of a channel

[`Channel::connect`] asks the host for a connection and gives [`Messages`], an iterator over
the events of the channel. The host supplies a [`Connector`], which opens a WebSocket, and a
[`Connection`], which gives its text messages.

| Subject | Rule |
| --- | --- |
| Channel types | `WebSocketChannel2023` alone. Any other type is refused, and the host is not asked. A `WebhookChannel2023` needs no seam: the server sends each message to a listener that the caller owns, and the caller gives the body to [`decode`] |
| Address | `receiveFrom` must be a `wss` URL with a host, and without userinfo, fragment or space. The crate does not check the port or an IP literal, so the host refuses those. An error does not repeat the URL, because the URL alone can give access to the channel |
| Host | It completes the handshake, answers pings, and bounds the time of each wait and the length of a message. A host without a clock refuses with [`Unconnected::NoClock`] |
| Refusal | A handshake that fails is a typed error. The crate does not try again |
| Message that does not decode | It is one error in the sequence, and the messages after it are read |
| Regular close | The sequence ends |
| Failure | The last item is [`ReceiveError::Connection`]. The events before it stand, and later ones can be lost |
| Reconnection | The host or the caller decides on it. The crate has no clock for a delay, and an ended channel can need a new subscription |
| Authentication | The crate adds no credentials to the handshake. [`Channel::connect`] accepts any channel, including one from [`Description::channels`], which may need an authorization that the crate does not add |

## Documents

A description and a channel must use the context of the protocol, [`CONTEXT`], or that of
Community Solid Server 7.3.1, [`COMMUNITY_SERVER_CONTEXT`], and their member names. Any other
context alone is refused. They can list other contexts beside a known one, which the crate does
not apply. A channel type or a feature in the namespace of the protocol is given in the
short form of [`short_name`], whichever form the document has. A request is written with
[`CONTEXT`], which that server reads. The crate does not expand JSON-LD, so it does not read another form of the same graph. A message is read by
its member names, whatever its context. An object that the crate reads is refused if it
repeats a member.

The rules come from the
[Solid Notifications Protocol](https://solidproject.org/TR/notifications-protocol), §§2 and 3, of
its version of 31 December 2022 (`notifications-protocol-20221231`).
The documents of the channel types are separate. The type `WebSocketChannel2023` is defined by
[the WebSocket channel document](https://solid.github.io/notifications/websocket-channel-2023),
Editor's Draft of 27 December 2022, and the connection of [`Channel::connect`] follows it. The
deployed server decides which types it offers, so the crate takes them from its caller.

The JSON reader and writer are `purrdf_lex::json`. The tests use synthetic documents. A test
of [`purrack-solid`](../purrack-solid) reads a recording of Community Solid Server 7.3.1.

Not in this crate: the request for a description resource and the links that lead to it, a
WebSocket implementation, and the delivery to an `ldp:inbox`.
