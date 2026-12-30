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
  It refuses with a 422 a body that it cannot process, including one with any other context,
  and a channel type that the server does not offer. The 415 checks come first.

A description and a channel must use the context of the protocol, [`CONTEXT`], and its member
names. They can list other contexts beside it, which the crate does not apply. The crate does
not expand JSON-LD, so it does not read another form of the same graph. A message is read by
its member names, whatever its context. An object that the crate reads is refused if it
repeats a member.

The rules come from the
[Solid Notifications Protocol](https://solidproject.org/TR/notifications-protocol), §§2 and 3.
The documents of the channel types are separate. The deployed server decides which types it
offers, so the crate takes them from its caller and checks no rule of a single type.

The JSON reader and writer are `purrdf_lex::json`. The tests use synthetic documents.

Not in this crate: the request for a description resource and the links that lead to it, the
connection of a channel, which the caller makes, and the delivery to an `ldp:inbox`.
