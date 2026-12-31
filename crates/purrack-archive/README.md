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
- `complete` is false if a resource could not be read, if a listing or a field `Link` can leave
  something out, or if the archive keeps a resource that this export did not read.

### What an export records for a resource that it did not read

An export reads what the listings and the links lead to. For each other resource that the archive
holds as live, it decides between two answers: the resource is gone and gets the kind `Absent`, or
it is kept as it was. Two things can name a resource:

- **Its container.** This is the nearest container above it by its URL that the export read or
  that the archive holds as live. A container of a pod holds nothing that does not lie below it, so
  the parent and the listings that an archive states do not matter here.
- **Its subject.** This is the resource that the archive says it is auxiliary to.

A resource is kept if one of the two may still name it:

- The container or the subject could not be read, or is itself kept.
- The listing of the container can leave something out. The server gives it in pages, a
  malformed field `Link` can hide that it does, it names a member that does not lie in its
  container, it speaks of a container that is not this one, or the archive cannot hold its graph.
- The links of the subject can leave something out. Its field `Link` is malformed or names a target
  outside the root, the export does not read the links of that resource, or it does not read the
  relation that the archive states.

In each other case the resource is gone. It is also gone if a link names it and the server answers
404. Resources that name each other, with nothing else that may name them, are gone together.

A resource that is kept gets a new observation if its place changed. The new one states the subject
unless the subject is gone, so an access control document stays one. A resource has one access
control document. If it was read and names another one below the root, the old one is no longer its
document, and the new observation of the old one states no subject. An observation states the
container if the container may still hold the resource and an earlier observation had it as a
member, or if nothing else leads to it.
A resource that was read by one of the two names keeps the other one while that may still name it.

The rule for a replaced access control document comes before the others: a malformed field `Link` of
the resource does not keep the old one in its place. A resource can have several descriptions, so
an old description that is kept stays one next to a new one.

The archive holds one subject for each resource. If several named it, and the one in the archive no
longer does, the export does not know that another one did.

The caller gives the name of the export and the IRI of the agent. The same answers at the same
times give the same bytes. A failed export leaves the archive as it was.

The export follows no pages of a listing and sends no conditional request, so each export reads
each resource again. It compares graphs with a search of limited size. If a graph has so many blank
nodes alike that the search ends without an answer, the graph counts as changed, and each export
records it again. A listing has the size limit of the client, and `Client::with_max_body` sets
the limit of any other resource.

## Read

`Archive::read` gives the latest observation of each resource. It refuses a file that is damaged
or not complete, and one that fails a check of the
[container profile](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/PF-container.md).
The checks are those of `purrdf-gts`. The crate checks no signature of an archive.

## Restore

`restore` writes the latest state below a container of a pod and gives one outcome for each
resource. A write creates, with `If-None-Match: *`, so what the server has already stays as it is.

- Until its access control document is written, a resource has the rules that it inherits on the
  server, and it keeps them if the document is not written. Restore a private pod below a container
  whose own rules are private.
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
- The server says where an access control document stands, and where a description stands that no
  container of the archive has as a member. Such a description gets the rules of that place, and not
  those of the container that it lay in. Any other description keeps its own name. If the archive
  has the resource under another name, the names that the document gives by its own URL follow it.
- At another root, each IRI below the old root is changed to the new one in graphs, and not in
  bytes. The IRIs of datatypes are changed too.
- A graph is written as Turtle, whatever its format was. The statements about a container are not
  written, since the server manages its listing.
- The server decides `ETag` and `Last-Modified`, so a later export of the restored pod differs in
  them.

### The order of the writes

Each write needs what comes before it:

1. **Containers**, also one that could not be read, and one that the archive says is auxiliary to
   something. What lies in them needs them, and a server can give a container that it creates for a
   member no document of its own.
2. **Resources that describe nothing.**
3. **Descriptions**, each after the resource that it describes, since the server names the place of
   a description there, and since `Existing::Leave` asks if this restore created that resource. A
   description of an access control document goes after the resource that the document governs, and
   counts as created with it. It is restored only if a container has it as a member, since the
   server does not have the document yet that would name its place.
4. **Access control documents.** A document can take the access of the restore away, so none is
   written while another resource waits. They go by the place that the server gave to what they
   govern. The deepest go first, and the one of a container after
   those of its members, since a container can give its rules to all below it. The document of the
   root is the last write. If an archive states several documents for one resource, the first by its
   URL is written, and the others are reported as `Exists`, or as `Unknown` if the first one takes
   the access away.

If an archive states several descriptions of one resource, they can go to the same place on the
server. The first one written stays, and the others are reported as `Exists`.

Descriptions that describe each other have no first one. With `Existing::Leave` they are reported
as not created, and with `Existing::Complete` those that a container has as members are written.

## Tests

The tests run both directions against a pod in memory, also with generated pods, and against
recorded exchanges with Community Solid Server 7.3.1, once with Web Access Control and once with
Access Control Policy.
That server refuses to create a description, with 405, and to create a container that exists, with
409. `restore` reports both as `Refused`.
