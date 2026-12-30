<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-write

The requests that write to a Solid pod, and the checks that run before one is sent.
The crate sends nothing. A caller passes each request to its exchange.

- `Patch` holds an N3 Patch with one insert-delete section. `Patch::check` refuses a
  subject that N3 cannot name (a literal or a variable), a triple term in any position,
  blank nodes in inserts or deletes, variables that no condition names, and IRIs that N3
  cannot write. `Patch::to_n3` writes the patch only when `check` passes.
- `check_graph` refuses a graph with a triple term. It records no loss.
- `create`, `replace`, `create_container`, `create_in_container` (a `POST` to a container)
  and `delete` build the request. `patch_request` builds an N3 Patch request whose
  `Content-Type` is chosen from the server's `Accept-Patch` field. A create carries
  `If-None-Match: *`; an update and a patch carry `If-Match` with a strong entity tag. A
  container path ends in a slash.
- `Outcome` names the status codes 409, 412 and 422 and the success codes.

Each request with a body carries its media type. A container creation and a delete have
no body and send no `Content-Type`. The project's written requirement says every `PUT`,
`POST` and `DELETE` carries one; the protocol requires it only on a request with content
(Solid Protocol §2.2). This crate follows the protocol, so the requirement is not met for
a bodyless request.

The rules come from the Solid Protocol, Draft Community Group Report of 12 May 2024,
§§2.1, 2.2 and 5.3.1. The example patch of §5.3.1 is the expected output of the test
`the_example_patch_of_the_protocol_is_written_byte_for_byte`, which compares its bytes with
`Patch::to_n3`.

Loss. The crate depends on `purrdf-core` 5.1.5. `loss::solid_profile` extends the builtin
profile with one caller-owned pair, `rdf-1.2-dataset` → `solid-n3-patch`, and the code
`rdf12-triple-term-n3-patch-rejected`. The builtin pairs keep their meanings, so the
`turtle` → `jsonld` code `rdf12-star-jsonld-rejected` is still in that profile.
`loss::refusal_ledger` records a loss only for `PatchError::TripleTerm`; the other
refusals concern syntax and record no code. `RequestError::loss` gives the same ledger for
a request that a patch refusal stopped. Check the ledger with `check_ledger_sound_in` and
render it with `render_json_in`, both given the profile from `solid_profile`. The builtin
profile alone does not register the Solid pair.

A reifier is a triple whose object is a triple term, so it is refused as a triple term. A
reifier without a triple term is not modelled and has no refusal here.

Not in this crate: the transport, the Turtle and JSON-LD pre-send refusals, a `Slug`
header, and the `Accept-Put` and `Accept-Post` format choices. This crate writes N3 Patch
only, so the media type of a create is the caller's.
