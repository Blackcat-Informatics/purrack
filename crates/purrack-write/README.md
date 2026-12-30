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
  for an update. A container path ends in a slash. A request with a body carries a media
  type; a container creation and a delete have no body and carry none.
- `Outcome` names the status codes 409, 412 and 422 and the success codes.

The rules come from the Solid Protocol, Draft Community Group Report of 12 May 2024,
§§2.1, 2.2 and 5.3.1. The example patch of §5.3.1 is the expected output of the test
`the_example_patch_of_the_protocol_is_written_byte_for_byte`, which compares its bytes with
`Patch::to_n3`.

Not in this crate: the transport and the Turtle and JSON-LD serializers.

Loss codes. The published `purrdf-core` 5.1.5 `loss` module gives the JSON-LD refusal
`rdf12-star-jsonld-rejected` for the pair `turtle` → `jsonld`, through `pair_loss_ledger`.
It has no Solid target and no code for a refused N3 Patch or a refused Turtle write. A
caller-owned target comes from `LossProfile::builtin().extend(...)`; the same profile must be
passed to `codes_for`, `render_json_in` and `check_ledger_sound_in`, because the free
`profile_for` sees only the built-in pairs. This crate does not depend on `purrdf-core` yet,
so its refusals carry no code.

The `Accept-Patch` format choice is `choose_patch_format`. It takes the field's text, so
it needs no transport, and it gives `text/n3` only when the server names it.
