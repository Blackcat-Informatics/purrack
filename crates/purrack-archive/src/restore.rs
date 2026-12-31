// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::cmp::Reverse;

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::AclDocument;
use purrack_exchange::{Clock, Fetch};
use purrack_solid::{AccessDocument, AccessWriteError, Client, ReadError, Written};
use purrack_write::{Outcome, RequestError, WriteRequest, create, create_container};
use purrdf_rdf::{RdfDiagnostic, RdfQuad, RdfTerm};

use crate::error::ArchiveError;
use crate::export::check_container;
use crate::graph::to_turtle;
use crate::observation::{Content, Kind, Observation};
use crate::read::Archive;

const TURTLE: &str = "text/turtle";
const ACP: &str = "http://www.w3.org/ns/solid/acp#";
const ACL: &str = "acl";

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
    /// The archive says that it could not be read, so it holds no content.
    Unreadable,
    /// The server names no place, or more than one, for an auxiliary resource, or it has no
    /// resource that this one belongs to.
    NoPlace,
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
/// the access control documents last, the one of the root after all others. Each write creates:
/// what the server has already stays as it is. Until its access control document is written, a
/// resource has the rules that it inherits on the server, also if the write of the document
/// fails.
///
/// If `root` is not the root of the archive, each IRI in a graph that lies below the old root is
/// changed to the new one, so that an access control document names the new resources. The same
/// holds for the names that a document gives by its own URL, if the server puts it at another
/// one. The bytes of a resource that is no graph stay as they are.
///
/// A graph is written as Turtle. The statements about a container are not written.
///
/// # Errors
/// [`ArchiveError::NotContainer`] if `root` names no container. What happens to a resource is
/// in its outcome and is no error.
pub fn restore<F: Fetch, C: Clock>(
    client: &Client<F, C>,
    archive: &Archive,
    root: &str,
) -> Result<Vec<Restored>, ArchiveError> {
    check_container(root)?;
    let places = Places {
        old: archive.root(),
        new: root,
    };
    let mut live: Vec<_> = archive.observations().filter(|o| o.is_live()).collect();
    live.sort_by_key(|observation| rank(observation));
    let restored = live.into_iter().map(|observation| {
        let (target, outcome) = if observation.kind == Kind::Unreadable {
            (None, RestoreOutcome::Unreadable)
        } else {
            match one(client, &places, observation) {
                Ok(done) | Err(done) => done,
            }
        };
        Restored {
            resource: observation.resource.clone(),
            target,
            outcome,
        }
    });
    Ok(restored.collect())
}

/// The order of the writes. The sort is stable, so equal ranks stay in the order of the URLs.
fn rank(observation: &Observation) -> (u8, Reverse<usize>, bool) {
    match &observation.auxiliary {
        None if observation.kind == Kind::Container => (0, Reverse(0), false),
        None => (1, Reverse(0), false),
        Some(auxiliary) if auxiliary.relation != ACL => (2, Reverse(0), false),
        // The deepest first, and a container after its members.
        Some(auxiliary) => {
            let subject = &auxiliary.subject;
            let depth = subject.matches('/').count();
            (3, Reverse(depth), subject.ends_with('/'))
        }
    }
}

type Done = (Option<String>, RestoreOutcome);

/// Restore one resource. Both sides of the result are its outcome, and an error is one that ends
/// the work early.
fn one<F: Fetch, C: Clock>(
    client: &Client<F, C>,
    places: &Places<'_>,
    observation: &Observation,
) -> Result<Done, Done> {
    let Some(auxiliary) = &observation.auxiliary else {
        let target = places.moved(&observation.resource);
        let request = if observation.kind == Kind::Container {
            create_container(&target).map_err(RestoreOutcome::Request)
        } else {
            creation(places, observation, &target)
        };
        return Ok(send(client, target, request));
    };
    let subject = places.moved(&auxiliary.subject);
    let unknown = |error| (None, RestoreOutcome::Unknown(Box::new(error)));
    if auxiliary.relation != ACL {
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

/// The old and the new root.
struct Places<'a> {
    old: &'a str,
    new: &'a str,
}

impl Places<'_> {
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
            other => other.clone(),
        };
        let quads = quads.iter().map(|quad| {
            let predicate = moved(&quad.predicate);
            RdfQuad::new(term(&quad.subject), predicate, term(&quad.object))
        });
        quads.collect()
    }
}
