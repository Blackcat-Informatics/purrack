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
  Of a JSON-LD body, only the statements that it yields are kept. A key that its context does not
  define is lost.
- A container is kept with its graph and its members.
- The targets of the links `acl` and `describedby` are kept if they lie below the root. The result
  names the others in `outside`, and does not follow the links that these resources have. A
  document that several resources name is kept as one of the first of them.
- A resource that cannot be read is recorded as `Unreadable`, with the status if an answer came.
  An answer without a media type counts as one, since an archive keeps no bytes without it. So
  does an answer of another resource after a redirect, and a partial one.
- A resource is recorded as `Absent` if the container or the resource that led to it was read now
  and no longer does, or is gone too. If that one could not be read, the archive keeps what it had.
- A listing can leave something out: the server gives it in pages, it names a member that does not
  lie in its container, it speaks of a container that is not this one, or the archive cannot hold
  its graph. Nothing counts as gone because such a listing does not have it.
- In the same way, nothing counts as gone because a resource does not link to it, if the field
  `Link` of that resource is malformed or names a target outside the root. A target that the
  server answers with 404 is gone in each case.
- A resource is kept if something that names it may still hold it, which is its container, the
  resource that it describes, or a container that lists it, and gone otherwise. So two
  resources that name each other, with nothing else that names them, are gone with their folder.
- If a resource is kept for one of these reasons, and the resource that it belonged to is gone, the
  archive says so by a new observation without that place. If the archive states no parent for a
  resource that is kept, the new observation states the container that listed it.
- `complete` is false if a resource could not be read, if a listing can leave something out, or if
  a field `Link` is malformed.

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

- Containers are written first, then the resources, then the descriptions, and access control
  documents last, the one of the root after all others. A description or an access control
  document waits until the resource that it describes has been written in this restore or has
  been refused. Descriptions that describe each other never see their subject. Under
  `Existing::Leave` each is reported as not created. Under `Existing::Complete` those that a
  container lists are written.
  Until its document is written, a resource has the rules that it inherits on the server,
  and it keeps them if the document is not written. Restore a private pod below a container whose
  own rules are private.
- With `Existing::Leave`, a resource gets an access control document or a description only if this
  restore created that resource. So no access control document that the archive states changes a
  rule for what the server has already. With
  `Existing::Complete`, each one that the server lacks is written. That is for a container that was
  made for the restore, or to go on after a restore that stopped, and it lets the archive decide
  who may read what is there.
- An archive is not trusted. Nothing is sent for a resource outside the root of the archive, or for
  one whose URL a server could read as a place outside the new root. A resource whose name ends in
  `.acl` or `.acr` is written only as the access control document that the server names. The
  crate does not know which other names a server gives these documents, and on such a server an
  archive can state one as an ordinary resource. Restore an archive from a stranger there only
  into a container that holds nothing else.
- The server says where an access control document or a description stands. A description that a
  container lists keeps its own name instead. If the archive has the
  resource under another name, the names that the document gives by its own URL follow it.
- At another root, each IRI below the old root is changed to the new one in graphs, and not in
  bytes. The IRIs of datatypes are changed too.
- A graph is written as Turtle, whatever its format was. The statements about a container are not
  written, since the server manages its listing.
- The server decides `ETag` and `Last-Modified`, so a later export of the restored pod differs in
  them.

The tests run both directions against a pod in memory, and against recorded exchanges with
Community Solid Server 7.3.1, once with Web Access Control and once with Access Control Policy.
That server refuses to create a description, with 405, and to create a container that exists, with
409. `restore` reports both as `Refused`.
