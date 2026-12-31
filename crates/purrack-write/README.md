<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-write

The requests that write to a Solid pod, and the checks that run before one is sent.
The crate sends nothing. `Client::write` of [`purrack-solid`](../purrack-solid) sends a
request and gives its `Outcome`.

- `Patch` holds an N3 Patch with one insert-delete section. `Patch::check` refuses a
  subject that N3 cannot name (a literal or a variable), a triple term in any position,
  blank nodes in inserts or deletes, variables that no condition names, IRIs and other term
  text that N3 cannot write, a literal as the subject of a triple, a predicate that is not an
  IRI or a variable, and prefixes that are not valid or have two namespaces.
  `Patch::to_n3` writes the patch only when `check` passes.
- `check_graph` refuses a graph with a triple term. It records no loss.
- `put_graph` and `post_graph` write a graph in a `GraphFormat`, which is Turtle or JSON-LD
  and nothing else. The triples are checked for triple terms first. Only the checked triples
  reach the caller's encoder, with the same format, and its bytes become the body. A refused
  graph reaches neither the encoder nor a request. The crate has no serializer.
- `create`, `replace`, `create_container`, `create_in_container` (a `POST` to a container)
  and `delete` build the other requests. A create carries `If-None-Match: *`; an update
  carries `If-Match` with a strong entity tag. A container path ends in a slash.
- `patch_request` builds an N3 Patch request whose `Content-Type` is chosen from the
  server's `Accept-Patch` field. `choose_graph_format` chooses Turtle or JSON-LD from the
  `Accept-Put` or `Accept-Post` field, where the most specific media range decides. A `q=0`
  parameter refuses a format in every field, and a field that is not a list of media ranges
  accepts no format.
- `Outcome` names the status codes 409, 412 and 422 and the success codes 200, 201, 204 and
  205. Community Solid Server 7.3.1 answers 205 for a change of a resource that exists, and 409
  for the creation of a container that exists.

The `Content-Type` follows the Solid content rule: a request carries it whenever the caller
supplies a representation, including a representation of zero bytes. A request with no content
carries none, which covers a container creation and a delete.

A `POST` carries no condition, and the entity tag of a delete or a patch is optional. Only
graphs and patches are checked for loss. `create`, `replace` and `create_in_container` send
the caller's bytes as they are.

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

A reifier is the subject of an `rdf:reifies` triple, whose object is a triple term. That
triple is refused. Other triples about the reifier hold no triple term and are not refused.

Not in this crate: the transport, the Turtle and JSON-LD serializers, and a `Slug` header.
The crate builds requests and does not send them.
