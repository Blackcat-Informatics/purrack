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
- `put_graph` and `post_graph` write a graph in a `Format` (Turtle or JSON-LD). The `triples`
  are checked before the body is attached, so refused `triples` build no request. The check
  covers `triples` only: the crate does not parse or compare the body, so a caller that passes
  a body which encodes a triple term, with `triples` that hold none, is not refused. The
  caller must pass the serialization of exactly `triples`.
- `create`, `replace`, `create_container`, `create_in_container` (a `POST` to a container)
  and `delete` build the other requests. A create carries `If-None-Match: *`; an update
  carries `If-Match` with a strong entity tag. A container path ends in a slash.
- `patch_request` builds an N3 Patch request whose `Content-Type` is chosen from the
  server's `Accept-Patch` field. `choose_graph_format` chooses Turtle or JSON-LD from the
  `Accept-Put` or `Accept-Post` field. A `q=0` parameter refuses a format in every field.
- `Outcome` names the status codes 409, 412 and 422 and the success codes.

Each request with a body carries its media type, including a zero-byte body. A container
creation and a delete have no body and send no `Content-Type`. The project's written
requirement says every `PUT`, `POST` and `DELETE` carries one; the protocol requires it only
on a request with content (Solid Protocol §2.2). This crate follows the protocol, so the
requirement is not met for a bodyless request.

The rules come from the Solid Protocol, Draft Community Group Report of 12 May 2024,
§§2.1, 2.2 and 5.3.1. The example patch of §5.3.1 is the expected output of the test
`the_example_patch_of_the_protocol_is_written_byte_for_byte`, which compares its bytes with
`Patch::to_n3`.

Loss. The crate depends on `purrdf-core` 5.1.5. `loss::solid_profile` extends the builtin
profile with three caller-owned pairs, one for each `Format`, from `rdf-1.2-dataset` to
`solid-turtle`, `solid-json-ld` and `solid-n3-patch`. Each has its own code, such as
`rdf12-triple-term-turtle-rejected`. The builtin pairs keep their meanings, so the
`turtle` → `jsonld` code `rdf12-star-jsonld-rejected` is still in that profile. The builtin
profile alone does not register the Solid pairs.

`RequestError::loss` gives the ledger of a refused graph or patch: a `Graph` refusal for a
format, or a `Patch` refusal that is a triple term. The other refusals concern syntax and
record no code. Check the ledger with `check_ledger_sound_in` and render it with
`render_json_in`, both given the profile from `solid_profile`.

A reifier is a triple whose object is a triple term, so it is refused as a triple term. A
reifier without a triple term is not refused, and a patch may delete it.

Not in this crate: the transport, the Turtle and JSON-LD serializers, and a `Slug` header.
The crate builds requests and does not send them.
