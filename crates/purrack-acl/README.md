<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-acl

Solid access control documents, read, written and evaluated locally. The crate covers
Web Access Control (WAC) and Access Control Policy (ACP). It sends nothing: a caller
supplies each document and passes each written one to its exchange. A local result
explains what a document says. The server alone decides access.

- `Dialect::detect` tells ACP from WAC by the `Link` targets with `rel="type"` in the
  response for the access control document.
- `Graph` holds every statement of a document, so properties and modes that the crate does
  not know survive a read and a write. `Graph::is_isomorphic` compares two graphs apart from
  the labels of blank nodes. A search that reaches its limit is an error, not a difference.
- The `wac` module reads and adds authorizations. `Effective::discover` walks from a
  resource up to the root container of the storage. `Effective::evaluate` names the
  authorizations that allow a mode, and says if the agent or the origin was refused.
- `wac::AclDocument::to_turtle` refuses a document for the root container unless an
  authorization gives an agent, a group or a known agent class `acl:Control` over it.
- A document with a triple term is read, and neither dialect writes it.
- The `acp` module reads and adds access control resources, access controls, policies and
  matchers. `acp::resolve` gives the granted modes from the document of a resource and the
  documents of the containers above it.

A WAC request requires one of the four modes that WAC defines, so another mode in a
document grants nothing. ACP defines no modes. It grants each mode by its exact IRI, and no
mode implies another.

A result can depend on something that the caller did not supply. `Evaluation::missing_groups`
lists groups without a document. `Resolution::unresolved` lists ACP records that are named
but not described, and matchers with a property that the crate does not know. While either
list has an entry, the server can decide differently.

The rules come from [WAC](https://solidproject.org/TR/wac), §§3 to 5 and 7, and
[ACP](https://solidproject.org/TR/acp), §§4, 6 and 7.2. The comments in the pseudocode of
ACP §6.4.2 and the first example of §4.3.1 settle the case of a policy with `acp:allOf` and no `acp:anyOf`: it is satisfied if all of
its `acp:allOf` matchers are.

The tests use synthetic documents. No test contacts a server.

Not in this crate: the transport, the discovery of `acl` links, the verification of
credentials, server enforcement, and conversion between WAC and ACP.
