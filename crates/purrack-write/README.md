<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-write

The requests that write to a Solid pod, and the checks that run before one is sent.
The crate sends nothing. A caller passes each request to its exchange.

- `patch` holds an N3 Patch with one insert-delete section. `Patch::check` refuses
  blank nodes in inserts or deletes, variables that no condition names, IRIs that N3
  cannot write, and triple terms, which a patch cannot represent. `Patch::to_n3` writes
  the patch only when `check` passes.
- `check_graph` refuses a graph with a triple term for Turtle, JSON-LD and N3 Patch.
- `create`, `replace`, `create_container`, `delete` and `patch_request` build the
  request, with `If-None-Match: *` for a create and `If-Match` with a strong entity tag
  for an update. A container path ends in a slash. Every request carries a media type.
- `Outcome` names the status codes 409, 412 and 422 and the success codes.

Not in this crate: the transport, the Turtle and JSON-LD serializers, and the N3 Patch
form that Solid §5.3.1 gives byte for byte. The byte form is unverified here.
