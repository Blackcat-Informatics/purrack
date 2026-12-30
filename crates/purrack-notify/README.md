<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-notify

Solid Notifications messages and subscription refusals. The crate decodes a notification
message from its JSON-LD text into an [`Event`], and it checks a subscription request before
the server answers it.

- [`decode`] reads `id`, `type` and `object`, which are required, and `state` and `published`,
  which are read when present. The `type` is one of `Create`, `Update`, `Delete`, `Add` and
  `Remove`; any other value is a typed error.
- [`check_subscription`] refuses a request whose media type is not `application/ld+json`
  with a 415, and a channel type that the server does not offer with a 422. The media type is
  checked first.

The crate opens no connection. A channel is a host seam, and no WebSocket or webhook is
implemented here. The JSON reader is `purrdf_lex::json`.

The channel-type documents are separate from the protocol document. Which channel types a
server offers is decided by the deployed server, so the crate takes the offered types from its
caller.
