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
- [`check_subscription`] refuses a request before a server answers it: with a 415 for a media
  type other than `application/ld+json` or an unknown `profile`, and with a 422 for a channel
  type that the server does not offer. The 415 checks come first.

A description and a channel must use the context of the protocol, [`CONTEXT`], and its member
names. The crate does not expand JSON-LD, so it refuses another context and does not read
another form of the same graph. A message is read by its member names, whatever its context.

The rules come from the
[Solid Notifications Protocol](https://solidproject.org/TR/notifications-protocol), §§2 and 3.
The documents of the channel types are separate. The deployed server decides which types it
offers, so the crate takes them from its caller and checks no rule of a single type.

The JSON reader and writer are `purrdf_lex::json`. The tests use synthetic documents.

Not in this crate: the request for a description resource and the links that lead to it, the
connection of a channel, which is a seam of the host, and the delivery to an `ldp:inbox`.
