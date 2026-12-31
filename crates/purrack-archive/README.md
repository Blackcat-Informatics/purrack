<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-archive

Export a container of a Solid pod to a GTS container archive, and restore it to a pod.
The crate uses the client of [`purrack-solid`](../purrack-solid) for each request. The host
supplies the network and the clock.

## Export

`export` reads a container and all that lies below it, and appends what it found to an archive in
memory. An archive holds one root and any number of exports. Each export holds an observation of
each resource that changed: its kind, its content, `ETag`, `Last-Modified` and media type, and its
place in the tree. If nothing changed, the archive gets no export.

- A resource whose body is one RDF 1.1 graph is kept as a graph. Any other body is kept as its
  bytes. That includes an RDF body that does not parse or that has a named graph or a triple term.
- A container is kept with its graph and its members.
- The targets of the links `acl` and `describedby` are kept if they lie below the root. The result
  names the others in `outside`, and does not follow the links that these resources have.
- A resource that cannot be read is recorded as `Unreadable`, with the status if an answer came.
  An answer without a media type counts as one, since an archive keeps no bytes without it.
- A resource is recorded as `Absent` if the container or the resource that led to it was read now
  and no longer does, or is gone too. If that one could not be read, the archive keeps what it had.
- `complete` is false if a resource could not be read, if a listing names a member that does not
  lie in its container, if a field `Link` is malformed, or if the archive cannot hold the graph of
  a container.

The caller gives the name of the export and the IRI of the agent. The same answers at the same
times give the same bytes. A failed export leaves the archive as it was.

The export follows no pages of a listing and sends no conditional request, so each export reads
each resource again. A listing has the size limit of the client, and `Client::with_max_body` sets
the limit of any other resource.

## Read

`Archive::read` gives the latest observation of each resource. It refuses a file that is damaged
or not complete, and one that fails a check of the
[container profile](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/PF-container.md).
The checks are those of `purrdf-gts`. The crate checks no signature of an archive.

## Restore

`restore` writes the latest state below a container of a pod and gives one outcome for each
resource. A write creates, with `If-None-Match: *`, so what the server has already stays as it is.

- Containers are written first, and access control documents last, the one of the root after all
  others. Until its document is written, a resource has the rules that it inherits on the server.
  Restore a private pod below a container whose own rules are private.
- The server says where an access control document or a description stands. If the archive has the
  resource under another name, the names that the document gives by its own URL follow it.
- At another root, each IRI below the old root is changed to the new one in graphs, and not in
  bytes.
- A graph is written as Turtle, whatever its format was. The statements about a container are not
  written, since the server manages its listing.
- The server decides `ETag` and `Last-Modified`, so a later export of the restored pod differs in
  them.

The tests run both directions against a pod in memory. The crate has not been run against another
Solid server.
