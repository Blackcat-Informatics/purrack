// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::AclDocument;
use purrack_exchange::{Clock, Fetch};
use purrack_solid::{AccessDocument, AccessWriteError, Client, ReadError, Written, canonical_url};
use purrack_write::{Outcome, RequestError, WriteRequest, create, create_container};
use purrdf_lex::percent;
use purrdf_rdf::{RdfDiagnostic, RdfLiteral, RdfQuad, RdfTerm};

use crate::error::ArchiveError;
use crate::export::{check_container, members};
use crate::graph::to_turtle;
use crate::observation::{Auxiliary, Content, Kind, Observation};
use crate::read::Archive;

const TURTLE: &str = "text/turtle";
const ACP: &str = "http://www.w3.org/ns/solid/acp#";
const ACL: &str = "acl";
const DESCRIPTION: &str = "describedby";

/// The endings that servers give the names of access control documents.
const ACCESS_NAMES: [&str; 2] = [".acl", ".acr"];

/// What a restore does with the access control documents and descriptions of the resources that
/// the server has already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existing {
    /// Write none of them. The restore changes no rule for a resource that it did not create.
    Leave,
    /// Write each one that the server does not have. This can change who may read what is in
    /// the target, and the archive decides how. It is for an archive that the caller trusts, to
    /// restore into a container that was made for it, or to go on after a restore that stopped.
    Complete,
}

/// What became of one resource.
#[derive(Debug)]
#[must_use = "a server can refuse a resource, and the outcome says so"]
pub struct Restored {
    /// The URL of the resource in the archive.
    pub resource: String,
    /// The URL that a request named, or would have named. The server decides where an auxiliary
    /// resource stands, so for one this is `None` until its place is known.
    pub target: Option<String>,
    /// What happened.
    pub outcome: RestoreOutcome,
}

/// What a restore did with a resource. Only [`RestoreOutcome::Written`] says that the server has
/// the resource from the archive.
#[derive(Debug)]
#[non_exhaustive]
pub enum RestoreOutcome {
    /// The server wrote it.
    Written,
    /// The server has a resource there, which was left as it is.
    Exists,
    /// The server refused it with this outcome.
    Refused(Outcome),
    /// The archive says that it could not be read, so it holds no content. A container is created
    /// also then, since its members need it, and has the outcome of that.
    Unreadable,
    /// The server names no place, or more than one, for an auxiliary resource, or it has no
    /// resource that this one belongs to, or the relation between the two is neither `acl` nor
    /// `describedby`.
    NoPlace,
    /// The URL does not lie below the root of the archive, or it does not lie below the new root
    /// in the way that a server reads it. Nothing was sent.
    Outside,
    /// The resource has a name that servers give an access control document, and the archive does
    /// not say that it is one. A write could change who has access. Nothing was sent.
    AccessName,
    /// This restore did not create the resource that this one belongs to, and [`Existing::Leave`]
    /// was asked for. Nothing was sent.
    NotCreated,
    /// The access control document is not one graph in the archive.
    NotAccess,
    /// The place of an auxiliary resource could not be read. Nothing was written.
    Unknown(Box<ReadError>),
    /// The graph cannot be written as Turtle. Nothing was sent.
    Turtle(Box<RdfDiagnostic>),
    /// The request is refused before it is sent, such as one with a malformed media type.
    Request(RequestError),
    /// The access control document was not written, see [`AccessWriteError`]. With
    /// [`AccessWriteError::Send`] the write is in doubt.
    Access(Box<AccessWriteError>),
    /// No answer came that says if the write was made, or the URL is not one of HTTP.
    InDoubt(Box<ReadError>),
}

/// Write the latest state of `archive` below the container `root` of a pod, and report each
/// resource that is not gone.
///
/// Containers come first, then the other resources, then the resources that describe them, and
/// the access control documents last, the one of the root after all others. The README of the crate
/// gives the reasons. Each write creates:
/// what the server has already stays as it is. `existing` says if a resource that the server has
/// may get an access control document or a description. Until its access control document is written, a
/// resource has the rules that it inherits on the server, also if the write of the document
/// fails.
///
/// If `root` is not the root of the archive, each IRI in a graph that lies below the old root is
/// changed to the new one, those of datatypes included, so that an access control document names the new resources. The same
/// holds for the names that a document gives by its own URL, if the server puts it at another
/// one. The bytes of a resource that is no graph stay as they are.
///
/// An archive can come from anywhere, and its URLs are not trusted. Nothing is sent for a resource
/// outside the root of the archive, and no request goes outside the new root but to a place that
/// the server names for an auxiliary resource.
///
/// A graph is written as Turtle. The statements about a container are not written.
///
/// # Errors
/// [`ArchiveError::NotContainer`] if `root` is not the URL of a container over HTTP. What happens to a resource is
/// in its outcome and is no error.
pub fn restore<'a, F: Fetch, C: Clock>(
    client: &Client<F, C>,
    archive: &'a Archive,
    root: &str,
    existing: Existing,
) -> Result<Vec<Restored>, ArchiveError> {
    check_container(root)?;
    let mut places = Places {
        old: archive.root(),
        new: canonical_url(root).ok_or_else(|| ArchiveError::NotContainer {
            url: root.to_owned(),
        })?,
        existing,
        created: BTreeMap::new(),
        already: BTreeMap::new(),
    };
    let mut live: Vec<_> = archive.observations().filter(|o| o.is_live()).collect();
    let members = members(archive);
    let auxiliary = |observation| server_place(observation, &members);
    live.sort_by_key(|observation| rank(observation));
    // The access control documents come after every other resource, so that none of them can refuse
    // a write that a resource needs. By the URL of a document this gives the resource that it
    // governs.
    let (mut documents, mut pending): (Vec<_>, Vec<_>) = live
        .into_iter()
        .partition(|o| auxiliary(o).is_some_and(|auxiliary| auxiliary.relation == ACL));
    let governed: BTreeMap<&str, &str> = documents
        .iter()
        .filter_map(|o| Some((o.resource.as_str(), o.auxiliary.as_ref()?.subject.as_str())))
        .collect();
    let mut order = Vec::new();
    while !pending.is_empty() {
        // A description goes after the resource that it describes, so each pass writes those
        // whose resources are not pending. A cycle of descriptions has none, and is written in
        // order, which gives each the outcome of a missing resource.
        let names: BTreeSet<&str> = pending.iter().map(|o| o.resource.as_str()).collect();
        let (ready, waiting): (Vec<_>, Vec<_>) = pending
            .into_iter()
            .partition(|o| !waits_for(o, &governed, &names));
        let (ready, waiting) = if ready.is_empty() {
            (waiting, Vec::new())
        } else {
            (ready, waiting)
        };
        pending = waiting;
        order.extend(ready);
    }
    let mut restored = Vec::new();
    let mut write = |places: &mut Places<'a>, observation: &'a Observation| {
        let needed = needed(observation, &governed);
        let done = one(client, places, observation, auxiliary(observation), needed);
        let (Ok((target, outcome)) | Err((target, outcome))) = done;
        let found = match &outcome {
            RestoreOutcome::Written => Some(&mut places.created),
            RestoreOutcome::Exists => Some(&mut places.already),
            _ => None,
        };
        if let (Some(found), Some(target)) = (found, &target) {
            found.insert(&observation.resource, target.clone());
        }
        restored.push(Restored {
            resource: observation.resource.clone(),
            target,
            outcome,
        });
    };
    for observation in order {
        write(&mut places, observation);
    }
    // Only now is it known where the server put what each document governs.
    documents.sort_by_cached_key(|document| places.turn(document));
    for document in documents {
        write(&mut places, document);
    }
    Ok(restored)
}

/// Whether a resource is a container. The archive holds one that could not be read as
/// [`Kind::Unreadable`], and its URL says what it is.
fn is_container(observation: &Observation) -> bool {
    match observation.kind {
        Kind::Container => true,
        Kind::Unreadable => observation.resource.ends_with('/'),
        _ => false,
    }
}

/// The resource that must be there before `observation` is written, if it belongs to one. An access
/// control document is written last, so what describes one needs the resource that it governs. A
/// container needs nothing, whatever the archive says that it belongs to, since its members need it.
fn needed<'a>(
    observation: &'a Observation,
    governed: &BTreeMap<&'a str, &'a str>,
) -> Option<&'a str> {
    if is_container(observation) {
        return None;
    }
    let mut subject = observation.auxiliary.as_ref()?.subject.as_str();
    // An archive can have documents that govern each other.
    for _ in 0..governed.len() {
        match governed.get(subject) {
            Some(next) => subject = next,
            None => break,
        }
    }
    (subject != observation.resource).then_some(subject)
}

/// Whether what `observation` needs is still `pending`.
fn waits_for(
    observation: &Observation,
    governed: &BTreeMap<&str, &str>,
    pending: &BTreeSet<&str>,
) -> bool {
    needed(observation, governed).is_some_and(|subject| pending.contains(subject))
}

/// The place of a resource that the server puts where it wants, which is never a container. A description that is also one of
/// the `members` keeps its own name, since nothing depends on the server knowing it as a
/// description.
fn server_place<'a>(
    observation: &'a Observation,
    members: &BTreeSet<&str>,
) -> Option<&'a Auxiliary> {
    let auxiliary = observation.auxiliary.as_ref();
    let auxiliary = auxiliary.filter(|_| !is_container(observation));
    let is_member = members.contains(observation.resource.as_str());
    auxiliary.filter(|auxiliary| auxiliary.relation == ACL || !is_member)
}

/// The order of the writes before the access control documents. The sort is stable, so equal ranks
/// stay in the order of the URLs.
fn rank(observation: &Observation) -> u8 {
    if is_container(observation) {
        0
    } else if observation.auxiliary.is_none() {
        1
    } else {
        2
    }
}

type Done = (Option<String>, RestoreOutcome);

/// Restore one resource, which the server puts where it wants if it is `auxiliary`, and which goes with
/// the resource `needed`. Both sides of the result are its outcome, and an error is one that ends
/// the work early.
fn one<F: Fetch, C: Clock>(
    client: &Client<F, C>,
    places: &Places<'_>,
    observation: &Observation,
    auxiliary: Option<&Auxiliary>,
    needed: Option<&str>,
) -> Result<Done, Done> {
    if observation.kind == Kind::Unreadable && !is_container(observation) {
        return Err((None, RestoreOutcome::Unreadable));
    }
    let Some(auxiliary) = auxiliary else {
        let target = places.below(&observation.resource);
        let target = target.ok_or((None, RestoreOutcome::Outside))?;
        if is_access_name(&target) {
            return Err((Some(target), RestoreOutcome::AccessName));
        }
        if places.existing == Existing::Leave
            && needed.is_some_and(|subject| !places.created.contains_key(subject))
        {
            return Err((Some(target), RestoreOutcome::NotCreated));
        }
        let request = if is_container(observation) {
            create_container(&target).map_err(RestoreOutcome::Request)
        } else {
            creation(places, observation, &target)
        };
        return Ok(send(client, target, request));
    };
    let below = places.below(&auxiliary.subject);
    below.ok_or((None, RestoreOutcome::Outside))?;
    let is_created = places.created.contains_key(auxiliary.subject.as_str());
    if places.existing == Existing::Leave && !is_created {
        return Err((None, RestoreOutcome::NotCreated));
    }
    let subject = places.of(&auxiliary.subject);
    let subject = subject.ok_or((None, RestoreOutcome::Outside))?;
    let unknown = |error| (None, RestoreOutcome::Unknown(Box::new(error)));
    if auxiliary.relation != ACL {
        if auxiliary.relation != DESCRIPTION {
            return Err((None, RestoreOutcome::NoPlace));
        }
        let resource = match client.get(&subject) {
            Ok(resource) => resource,
            // The resource that this one describes was not written.
            Err(ReadError::Status(resource)) if resource.status() == 404 => {
                return Err((None, RestoreOutcome::NoPlace));
            }
            Err(error) => return Err(unknown(error)),
        };
        let mut found = resource.related(&auxiliary.relation).map_err(unknown)?;
        found.sort();
        found.dedup();
        let (Some(target), true) = (found.pop(), found.is_empty()) else {
            return Err((None, RestoreOutcome::NoPlace));
        };
        if is_access_name(&target) {
            return Err((Some(target), RestoreOutcome::AccessName));
        }
        let request = creation(places, observation, &target);
        return Ok(send(client, target, request));
    }
    let target = client.access_target(&subject).map_err(unknown)?;
    let target = target.ok_or((None, RestoreOutcome::NoPlace))?;
    let url = target.url().to_owned();
    let done = |outcome| (Some(url.clone()), outcome);
    if target.control().is_some() {
        return Ok(done(RestoreOutcome::Exists));
    }
    let Content::Graph(quads) = &observation.content else {
        return Err(done(RestoreOutcome::NotAccess));
    };
    let quads = places.graph(quads, &observation.resource, &url);
    let turtle = to_turtle(&quads).map_err(|e| done(RestoreOutcome::Turtle(Box::new(e))))?;
    let parsed = if quads.iter().any(is_policy) {
        AcrDocument::from_turtle(&turtle, &url).map(AccessDocument::Acp)
    } else {
        AclDocument::from_turtle(&turtle, &url).map(AccessDocument::Wac)
    };
    let refused = |error| done(RestoreOutcome::Access(Box::new(error)));
    let document = parsed.map_err(|error| {
        refused(AccessWriteError::Document {
            url: url.clone(),
            error: Box::new(error),
        })
    })?;
    let written = client.write_access(&target, &document).map_err(refused)?;
    Ok(done(outcome(&written)))
}

/// The request that creates a resource with its content.
fn creation(
    places: &Places<'_>,
    observation: &Observation,
    target: &str,
) -> Result<WriteRequest, RestoreOutcome> {
    let request = match &observation.content {
        Content::Graph(quads) => {
            let turtle = to_turtle(&places.graph(quads, &observation.resource, target));
            let turtle = turtle.map_err(|error| RestoreOutcome::Turtle(Box::new(error)))?;
            create(target, TURTLE, turtle)
        }
        Content::Bytes(bytes) => {
            let media_type = observation.media_type.as_deref().unwrap_or_default();
            create(target, &String::from_utf8_lossy(media_type), bytes.clone())
        }
        Content::None => return Err(RestoreOutcome::Unreadable),
    };
    request.map_err(RestoreOutcome::Request)
}

fn send<F: Fetch, C: Clock>(
    client: &Client<F, C>,
    target: String,
    request: Result<WriteRequest, RestoreOutcome>,
) -> Done {
    let outcome = match request.map(|request| client.write(&request)) {
        Ok(Ok(written)) => outcome(&written),
        Ok(Err(error)) => RestoreOutcome::InDoubt(Box::new(error)),
        Err(outcome) => outcome,
    };
    (Some(target), outcome)
}

/// Each write creates, so a condition that fails says that there is a resource already.
const fn outcome(written: &Written) -> RestoreOutcome {
    match written.outcome {
        Outcome::Written => RestoreOutcome::Written,
        Outcome::PreconditionFailed => RestoreOutcome::Exists,
        other => RestoreOutcome::Refused(other),
    }
}

/// Whether a statement uses the vocabulary of Access Control Policy.
fn is_policy(quad: &RdfQuad) -> bool {
    let object = matches!(&quad.object, RdfTerm::Iri(iri) if iri.starts_with(ACP));
    object || quad.predicate.starts_with(ACP)
}

/// The path of `url` as a server can read it: escaped letters, dots and slashes as such.
fn as_read(url: &str) -> String {
    let url = percent::normalize(url);
    url.replace("%2F", "/").replace("%5C", "/")
}

fn is_access_name(url: &str) -> bool {
    let name = as_read(url).to_ascii_lowercase();
    let name = name.trim_end_matches('/');
    ACCESS_NAMES.iter().any(|ending| name.ends_with(ending))
}

/// Where the resources of the archive go.
struct Places<'a> {
    old: &'a str,
    /// In the spelling of the client.
    new: String,
    existing: Existing,
    /// The URLs that this restore created, by the URL in the archive.
    created: BTreeMap<&'a str, String>,
    /// The URLs at which the server had a resource already, by the URL in the archive.
    already: BTreeMap<&'a str, String>,
}

impl Places<'_> {
    /// The URL for the resource `url` of the archive, or `None` if it does not lie below both roots.
    fn below(&self, url: &str) -> Option<String> {
        let target = format!("{}{}", self.new, url.strip_prefix(self.old)?);
        let has_dots = as_read(&target)
            .split('/')
            .any(|segment| matches!(segment, "." | ".."));
        // The client sends its own spelling, so a URL with another one is not what it says.
        let is_same = canonical_url(&target).as_ref() == Some(&target);
        (is_same && !has_dots && !target.contains('?')).then_some(target)
    }

    /// The URL that the resource `url` of the archive has on the server. The server can have put a
    /// description at a place of its own, also in an earlier restore.
    fn of(&self, url: &str) -> Option<String> {
        let known = self.created.get(url);
        let known = known.or_else(|| self.already.get(url));
        known.cloned().or_else(|| self.below(url))
    }

    /// When an access control document is written, by the place of the resource that it governs: the
    /// deepest first, and a container after its members.
    fn turn(&self, document: &Observation) -> (Reverse<usize>, bool) {
        let subject = document.auxiliary.as_ref().map(|place| &*place.subject);
        let subject = subject.unwrap_or_default();
        let place = self.of(subject).unwrap_or_default();
        (Reverse(place.matches('/').count()), place.ends_with('/'))
    }

    fn moved(&self, iri: &str) -> String {
        iri.strip_prefix(self.old)
            .map_or_else(|| iri.to_owned(), |rest| format!("{}{rest}", self.new))
    }

    /// The graph of the resource `old`, which gets the URL `new`. A server can give an auxiliary
    /// resource a name of its own choice, and the names in its document that begin with the URL
    /// of the document follow it.
    fn graph(&self, quads: &[RdfQuad], old: &str, new: &str) -> Vec<RdfQuad> {
        let moved = |iri: &str| match iri.strip_prefix(old) {
            Some(rest) if rest.is_empty() || rest.starts_with('#') => format!("{new}{rest}"),
            _ => self.moved(iri),
        };
        let term = |term: &RdfTerm| match term {
            RdfTerm::Iri(iri) => RdfTerm::iri(moved(iri)),
            RdfTerm::Literal(literal) => RdfTerm::literal(RdfLiteral {
                datatype: literal.datatype.as_deref().map(moved),
                ..literal.clone()
            }),
            other => other.clone(),
        };
        let quads = quads.iter().map(|quad| {
            let predicate = moved(&quad.predicate);
            RdfQuad::new(term(&quad.subject), predicate, term(&quad.object))
        });
        quads.collect()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use purrack_exchange::{
        Clock, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime, Verb,
    };
    use purrack_solid::Client;

    use super::{Existing, RestoreOutcome, restore};
    use crate::fold::{ExportFacts, append};
    use crate::observation::{Auxiliary, Content, Kind, Observation};
    use crate::read::Archive;

    const OLD: &str = "https://old.test/pod/";
    const NEW: &str = "https://new.test/a/";

    /// A server that creates whatever it does not have, and keeps the URLs of the writes.
    #[derive(Default)]
    struct Willing(RefCell<Vec<String>>);

    impl Fetch for Willing {
        fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
            let is_there = self.0.borrow().iter().any(|url| url == request.url);
            let status = match request.verb {
                Verb::Put if is_there => 412,
                Verb::Put => {
                    self.0.borrow_mut().push(request.url.to_owned());
                    201
                }
                _ => 200,
            };
            let url = request.url;
            let places = format!("<{url}.acl>; rel=\"acl\", <{url}.meta>; rel=\"describedby\"");
            Ok(Fetched {
                status,
                headers: vec![("link".to_owned(), places)],
                final_url: None,
                body: Vec::new(),
            })
        }
    }

    struct Still;

    impl Clock for Still {
        fn now(&self) -> Result<UnixTime, Unavailable> {
            Ok(UnixTime::from_micros(0))
        }
    }

    /// An archive that passes each check of the profile and that no export makes: the root holds
    /// bytes at each of `members`, and each of `auxiliaries` has a relation to its subject.
    fn forged(members: &[&str], auxiliaries: &[(&str, &str)]) -> Archive {
        let bytes = |url: &str| Observation {
            media_type: Some(b"text/turtle".to_vec()),
            content: Content::Bytes(b"<> <urn:x:p> 1 .".to_vec()),
            ..Observation::new(url.to_owned(), Kind::NonRdf, 0)
        };
        let mut found = vec![Observation {
            contains: members.iter().map(|url| (*url).to_owned()).collect(),
            content: Content::Graph(Vec::new()),
            ..Observation::new(OLD.to_owned(), Kind::Container, 0)
        }];
        found.extend(members.iter().map(|url| Observation {
            parent: Some(OLD.to_owned()),
            ..bytes(url)
        }));
        let names = auxiliaries.iter().enumerate();
        found.extend(names.map(|(at, (subject, relation))| Observation {
            auxiliary: Some(Auxiliary {
                subject: (*subject).to_owned(),
                relation: (*relation).to_owned(),
            }),
            ..bytes(&format!("urn:x:auxiliary:{at}"))
        }));
        archive(&found.iter().collect::<Vec<_>>())
    }

    fn archive(found: &[&Observation]) -> Archive {
        let facts = ExportFacts {
            export: "urn:x:forged",
            agent: "urn:x:agent",
            root: OLD,
            exported_at: 0,
            complete: true,
        };
        let mut archive = Vec::new();
        append(&mut archive, facts, found).expect("an archive");
        Archive::read(&archive).expect("an archive")
    }

    #[test]
    fn no_archive_makes_a_restore_write_outside_its_target() {
        let outside = [
            "https://victim.test/inbox/x",
            "https://old.test/other",
            "https://old.test/pod/../../b/x",
            "https://old.test/pod/%2e%2E/b/x",
            "https://old.test/pod/..%2Fb%2fx",
            "https://old.test/pod/d/.%2e%5Cb",
            "https://old.test/pod/x?ext=acl",
        ];
        let subjects = outside.map(|url| (url, "acl"));
        let archive = forged(&outside, &subjects);
        let server = Willing::default();
        let client = Client::new(&server, Still);
        let restored = restore(&client, &archive, NEW, Existing::Complete).expect("a restore");
        assert_eq!(restored.len(), 1 + 2 * outside.len());
        for one in restored.iter().filter(|one| one.resource != OLD) {
            let refused = matches!(one.outcome, RestoreOutcome::Outside);
            assert!(refused && one.target.is_none(), "{one:?}");
        }
        assert_eq!(*server.0.borrow(), [NEW]);
    }

    #[test]
    fn a_description_that_only_a_listing_names_as_a_member_keeps_its_name() {
        let (photo, about) = (format!("{OLD}photo"), format!("{OLD}photo.ttl"));
        let bytes = |url: &str| Observation {
            media_type: Some(b"text/turtle".to_vec()),
            content: Content::Bytes(Vec::new()),
            ..Observation::new(url.to_owned(), Kind::NonRdf, 0)
        };
        let root = Observation {
            contains: vec![photo.clone(), about.clone()],
            content: Content::Graph(Vec::new()),
            ..Observation::new(OLD.to_owned(), Kind::Container, 0)
        };
        let described = Observation {
            auxiliary: Some(Auxiliary {
                subject: photo.clone(),
                relation: "describedby".to_owned(),
            }),
            ..bytes(&about)
        };
        let archive = archive(&[&root, &bytes(&photo), &described]);
        for existing in [Existing::Leave, Existing::Complete] {
            let server = Willing::default();
            let client = Client::new(&server, Still);
            let restored = restore(&client, &archive, NEW, existing).expect("a restore");
            assert!(
                restored
                    .iter()
                    .all(|one| matches!(one.outcome, RestoreOutcome::Written))
            );
            let names = ["", "photo", "photo.ttl"].map(|name| format!("{NEW}{name}"));
            assert_eq!(*server.0.borrow(), names);
        }
    }

    #[test]
    fn a_container_is_written_before_its_members_whatever_it_belongs_to() {
        let [photo, folder, member, document] =
            ["photo", "d/", "d/x", "d/.acl"].map(|name| format!("{OLD}{name}"));
        let container = |url: &str, members: &[&String]| Observation {
            contains: members.iter().map(|url| (*url).clone()).collect(),
            content: Content::Graph(Vec::new()),
            ..Observation::new(url.to_owned(), Kind::Container, 0)
        };
        let bytes = |url: &str| Observation {
            media_type: Some(b"text/turtle".to_vec()),
            content: Content::Bytes(Vec::new()),
            ..Observation::new(url.to_owned(), Kind::NonRdf, 0)
        };
        let belongs = |subject: &str, relation: &str| {
            Some(Auxiliary {
                subject: subject.to_owned(),
                relation: relation.to_owned(),
            })
        };
        for (relation, is_listed) in [("timemap", true), ("describedby", false), ("acl", true)] {
            let listed = if is_listed {
                vec![&photo, &folder]
            } else {
                vec![&photo]
            };
            let archive = archive(&[
                &container(OLD, &listed),
                &Observation {
                    auxiliary: belongs(&photo, relation),
                    ..container(&folder, &[&member])
                },
                &bytes(&photo),
                &bytes(&member),
                &Observation {
                    auxiliary: belongs(&folder, "acl"),
                    ..bytes(&document)
                },
            ]);
            let server = Willing::default();
            let client = Client::new(&server, Still);
            let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
            let names = ["", "d/", "d/x", "photo"].map(|name| format!("{NEW}{name}"));
            assert_eq!(*server.0.borrow(), names, "{relation}");
            // The server was asked for the place of the document: its container counts as created.
            let last = restored.last().expect("the document");
            assert_eq!(last.resource, document);
            assert!(
                matches!(last.outcome, RestoreOutcome::Unknown(_)),
                "{last:?}"
            );
        }
    }

    #[test]
    fn documents_go_by_the_place_that_the_server_gave_to_what_they_govern() {
        // The description of the folder lies beside it in the archive, and in it on the server.
        let [folder, about] = ["d/", "d.meta"].map(|name| format!("{OLD}{name}"));
        let container = |url: &str, members: &[&String]| Observation {
            contains: members.iter().map(|url| (*url).clone()).collect(),
            content: Content::Graph(Vec::new()),
            ..Observation::new(url.to_owned(), Kind::Container, 0)
        };
        let auxiliary = |url: &str, subject: &str, relation: &str| Observation {
            media_type: Some(b"text/turtle".to_vec()),
            content: Content::Bytes(Vec::new()),
            auxiliary: Some(Auxiliary {
                subject: subject.to_owned(),
                relation: relation.to_owned(),
            }),
            ..Observation::new(url.to_owned(), Kind::NonRdf, 0)
        };
        let documents = [&about, &folder].map(|url| format!("{url}.acl"));
        let archive = archive(&[
            &container(OLD, &[&folder]),
            &container(&folder, &[]),
            &auxiliary(&about, &folder, "describedby"),
            &auxiliary(&documents[0], &about, "acl"),
            &auxiliary(&documents[1], &folder, "acl"),
        ]);
        let server = Willing::default();
        let client = Client::new(&server, Still);
        let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
        let names = ["", "d/", "d/.meta"].map(|name| format!("{NEW}{name}"));
        assert_eq!(*server.0.borrow(), names);
        let order = restored.iter().skip(names.len()).map(|one| &one.resource);
        assert!(order.eq(&documents));

        // A second run finds the description at that place, and looks for its document there.
        let restored = restore(&client, &archive, NEW, Existing::Complete).expect("a restore");
        let find = |url: &str| restored.iter().find(|one| one.resource == url);
        let found = find(&about).expect("the description");
        assert!(matches!(found.outcome, RestoreOutcome::Exists), "{found:?}");
        let asked = format!("{:?}", find(&documents[0]).expect("its document").outcome);
        assert!(asked.contains("https://new.test/a/d/.meta.acl"), "{asked}");
    }

    #[test]
    fn no_archive_passes_an_access_control_document_off_as_something_else() {
        let names = [
            "https://old.test/pod/.acl",
            "https://old.test/pod/photo.%61cl",
            "https://old.test/pod/photo.ACR",
        ];
        // Relations are compared without regard to case, so `ACL` would find the document too.
        let archive = forged(&names, &[(OLD, "ACL")]);
        let server = Willing::default();
        let client = Client::new(&server, Still);
        let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
        for one in &restored {
            let expected = match one.resource.as_str() {
                OLD => matches!(one.outcome, RestoreOutcome::Written),
                "urn:x:auxiliary:0" => matches!(one.outcome, RestoreOutcome::NoPlace),
                _ => matches!(one.outcome, RestoreOutcome::AccessName),
            };
            assert!(expected, "{one:?}");
        }
        assert_eq!(*server.0.borrow(), [NEW]);
    }
}
