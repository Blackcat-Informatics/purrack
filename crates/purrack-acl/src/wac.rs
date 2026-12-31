// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Web Access Control: authorizations, the effective document and its evaluation.

use std::collections::HashMap;
use std::fmt;

use purrdf_rdf::RdfTerm;

use crate::graph::{Error, Graph, Index, RDF_TYPE};

const AUTHORIZATION: &str = "http://www.w3.org/ns/auth/acl#Authorization";
const ACCESS_TO: &str = "http://www.w3.org/ns/auth/acl#accessTo";
const DEFAULT: &str = "http://www.w3.org/ns/auth/acl#default";
const AGENT: &str = "http://www.w3.org/ns/auth/acl#agent";
const AGENT_GROUP: &str = "http://www.w3.org/ns/auth/acl#agentGroup";
const AGENT_CLASS: &str = "http://www.w3.org/ns/auth/acl#agentClass";
const ORIGIN: &str = "http://www.w3.org/ns/auth/acl#origin";
const MODE: &str = "http://www.w3.org/ns/auth/acl#mode";
const HAS_MEMBER: &str = "http://www.w3.org/2006/vcard/ns#hasMember";

/// The agent class of every agent, signed in or not.
pub const PUBLIC: &str = "http://xmlns.com/foaf/0.1/Agent";
/// The agent class of every agent that is signed in.
pub const AUTHENTICATED: &str = "http://www.w3.org/ns/auth/acl#AuthenticatedAgent";

/// An access mode that a request can require.
///
/// A document can hold other modes. They are kept, and they grant none of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Read the resource.
    Read,
    /// Create, change or delete the resource.
    Write,
    /// Add to the resource. `acl:Write` allows it too.
    Append,
    /// Read and write the access control document of the resource.
    Control,
}

impl Mode {
    /// The IRI of the mode.
    #[must_use]
    pub const fn iri(self) -> &'static str {
        match self {
            Self::Read => "http://www.w3.org/ns/auth/acl#Read",
            Self::Write => "http://www.w3.org/ns/auth/acl#Write",
            Self::Append => "http://www.w3.org/ns/auth/acl#Append",
            Self::Control => "http://www.w3.org/ns/auth/acl#Control",
        }
    }
}

/// One authorization. Values that are not IRIs stay in the [`Graph`] only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    /// The IRI or blank node that names the authorization.
    pub name: RdfTerm,
    /// The resources it covers, from `acl:accessTo`.
    pub access_to: Vec<String>,
    /// The containers whose members inherit it, from `acl:default`.
    pub default: Vec<String>,
    /// The `WebID`s it names, from `acl:agent`.
    pub agents: Vec<String>,
    /// The groups it names, from `acl:agentGroup`.
    pub agent_groups: Vec<String>,
    /// The classes it names, from `acl:agentClass`.
    pub agent_classes: Vec<String>,
    /// The web origins it names, from `acl:origin`.
    pub origins: Vec<String>,
    /// The IRIs of the modes, including modes that this crate does not know.
    pub modes: Vec<String>,
}

impl Authorization {
    /// An authorization with a name and no values.
    #[must_use]
    pub const fn new(name: RdfTerm) -> Self {
        Self {
            name,
            access_to: Vec::new(),
            default: Vec::new(),
            agents: Vec::new(),
            agent_groups: Vec::new(),
            agent_classes: Vec::new(),
            origins: Vec::new(),
            modes: Vec::new(),
        }
    }

    fn read(index: &Index<'_>, name: &RdfTerm) -> Self {
        Self {
            name: name.clone(),
            access_to: index.iris(name, ACCESS_TO),
            default: index.iris(name, DEFAULT),
            agents: index.iris(name, AGENT),
            agent_groups: index.iris(name, AGENT_GROUP),
            agent_classes: index.iris(name, AGENT_CLASS),
            origins: index.iris(name, ORIGIN),
            modes: index.iris(name, MODE),
        }
    }

    fn properties(&self) -> impl Iterator<Item = (&'static str, RdfTerm)> + '_ {
        [
            (ACCESS_TO, &self.access_to),
            (DEFAULT, &self.default),
            (AGENT, &self.agents),
            (AGENT_GROUP, &self.agent_groups),
            (AGENT_CLASS, &self.agent_classes),
            (ORIGIN, &self.origins),
            (MODE, &self.modes),
        ]
        .into_iter()
        .flat_map(|(predicate, values)| {
            values
                .iter()
                .map(move |value| (predicate, RdfTerm::iri(value.as_str())))
        })
    }

    /// Whether it has an object, a mode and a subject, which it needs to apply.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        let has_object = !self.access_to.is_empty() || !self.default.is_empty();
        let has_subject = !self.agents.is_empty()
            || !self.agent_groups.is_empty()
            || !self.agent_classes.is_empty()
            || !self.origins.is_empty();
        has_object && has_subject && !self.modes.is_empty()
    }

    /// Whether it allows a mode. `acl:Write` allows [`Mode::Append`] too.
    #[must_use]
    pub fn allows(&self, mode: Mode) -> bool {
        let has = |mode: Mode| self.modes.iter().any(|iri| iri == mode.iri());
        has(mode) || (mode == Mode::Append && has(Mode::Write))
    }

    fn names_an_agent(&self) -> bool {
        !self.agents.is_empty()
            || !self.agent_groups.is_empty()
            || self
                .agent_classes
                .iter()
                .any(|class| class == PUBLIC || class == AUTHENTICATED)
    }
}

/// What a document controls, which decides the check made before it is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    /// The root container of a storage, by its URL.
    Root(&'a str),
    /// Any other resource. Without its document, it inherits from a container.
    ///
    /// Never use this for a root container: its document is then written without the
    /// check for `acl:Control`, and can leave a storage that nobody controls.
    Other,
}

/// An access control document of WAC.
#[derive(Clone, Debug, Default)]
pub struct AclDocument {
    graph: Graph,
}

impl AclDocument {
    /// Reads a Turtle document. `base` is the URL it was read from.
    ///
    /// # Errors
    ///
    /// [`Error::Parse`] if the bytes are not Turtle.
    pub fn from_turtle(bytes: &[u8], base: &str) -> Result<Self, Error> {
        Graph::from_turtle(bytes, base).map(|graph| Self { graph })
    }

    /// All statements of the document.
    #[must_use]
    pub const fn graph(&self) -> &Graph {
        &self.graph
    }

    /// The records of type `acl:Authorization`, including incomplete ones.
    #[must_use]
    pub fn authorizations(&self) -> Vec<Authorization> {
        let index = self.graph.index();
        index
            .order
            .iter()
            .filter(|name| index.has(name, RDF_TYPE, AUTHORIZATION))
            .map(|name| Authorization::read(&index, name))
            .collect()
    }

    /// Adds an authorization.
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] if it would grant nothing, [`Error::Name`] if its name
    /// is a literal or a triple term, and [`Error::NameInUse`] if the document
    /// already describes that name.
    pub fn insert(&mut self, authorization: &Authorization) -> Result<(), Error> {
        if !authorization.is_complete() {
            return Err(Error::Incomplete(authorization.name.clone()));
        }
        self.graph.describe(
            &authorization.name,
            AUTHORIZATION,
            authorization.properties(),
        )
    }

    /// Writes the document as Turtle.
    ///
    /// # Errors
    ///
    /// [`Error::NoControl`] if the target is a root container and no authorization
    /// gives an agent, a group or a known agent class `acl:Control` over it through
    /// `acl:accessTo`. [`Error::TripleTerm`] if a statement has a triple term, and
    /// [`Error::Write`] if a term is not valid in RDF.
    pub fn to_turtle(&self, target: Target<'_>) -> Result<Vec<u8>, Error> {
        if let Target::Root(root) = target {
            let controlled = self.authorizations().iter().any(|authorization| {
                authorization.allows(Mode::Control)
                    && authorization.names_an_agent()
                    && authorization.access_to.iter().any(|object| object == root)
            });
            if !controlled {
                return Err(Error::NoControl {
                    root: root.to_owned(),
                });
            }
        }
        self.graph.to_turtle()
    }
}

/// Why no effective document was found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoveryError<E> {
    /// The root does not end in a slash, or the resource is not below it. A path
    /// with a `.` or `..` segment is not below it either.
    OutsideRoot,
    /// Even the root container has no document. The specification requires one.
    NoRootDocument,
    /// The caller could not read a document.
    Fetch(E),
}

impl<E: fmt::Display> fmt::Display for DiscoveryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutsideRoot => f.write_str("the resource is not below the root container"),
            Self::NoRootDocument => f.write_str("the root container has no document"),
            Self::Fetch(cause) => write!(f, "a document could not be read: {cause}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for DiscoveryError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fetch(cause) => Some(cause),
            _ => None,
        }
    }
}

/// The document that controls a resource.
#[derive(Clone, Debug)]
pub struct Effective {
    document: AclDocument,
    source: String,
    inherited: bool,
}

impl Effective {
    /// Finds the document by a walk from the resource up to `root`, the URL of the
    /// root container of the storage.
    ///
    /// The walk ignores the query and the fragment of `resource`, so the document of the
    /// path controls every query on it. For the query this is an assumption of this crate:
    /// WAC states no rule for it.
    ///
    /// `fetch` receives the URL of a resource or container, not of its document. It
    /// reads the `acl` link of that URL and returns the document, or `None` only if
    /// the server answered 404 for it. Every other failure is an error, because a
    /// document that exists but cannot be read stops inheritance.
    ///
    /// # Errors
    ///
    /// See [`DiscoveryError`].
    pub fn discover<E>(
        resource: &str,
        root: &str,
        mut fetch: impl FnMut(&str) -> Result<Option<AclDocument>, E>,
    ) -> Result<Self, DiscoveryError<E>> {
        let resource = resource.split_once('#').map_or(resource, |(url, _)| url);
        let path = resource.split_once('?').map_or(resource, |(url, _)| url);
        let mut below = path
            .strip_prefix(root)
            .filter(|below| root.ends_with('/') && !below.split('/').any(is_dot_segment))
            .ok_or(DiscoveryError::OutsideRoot)?;
        // A query names the same document as its path, so the walk starts from the path.
        let mut current = path.to_owned();
        let mut inherited = false;
        loop {
            if let Some(document) = fetch(&current).map_err(DiscoveryError::Fetch)? {
                return Ok(Self {
                    document,
                    source: current,
                    inherited,
                });
            }
            if below.is_empty() {
                return Err(DiscoveryError::NoRootDocument);
            }
            let member = below.strip_suffix('/').unwrap_or(below);
            let parent = member.rfind('/').map_or(0, |slash| slash + 1);
            below = below.get(..parent).unwrap_or_default();
            current = format!("{root}{below}");
            inherited = true;
        }
    }

    /// The document.
    #[must_use]
    pub const fn document(&self) -> &AclDocument {
        &self.document
    }

    /// The resource or container that the document belongs to.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether the document belongs to a container above the resource.
    #[must_use]
    pub const fn is_inherited(&self) -> bool {
        self.inherited
    }

    /// Finds the authorizations that allow `mode` for a request.
    ///
    /// An inherited document applies through `acl:default` only, and a document of
    /// the resource itself through `acl:accessTo` only.
    #[must_use]
    pub fn evaluate(&self, mode: Mode, request: Request<'_>, groups: &Groups) -> Evaluation {
        let mut result = Evaluation {
            granted: false,
            agent_grants: Vec::new(),
            origin_grants: Vec::new(),
            missing_groups: Vec::new(),
        };
        let mut public = false;
        for authorization in self.document.authorizations() {
            let objects = if self.inherited {
                &authorization.default
            } else {
                &authorization.access_to
            };
            if !authorization.allows(mode) || !objects.contains(&self.source) {
                continue;
            }
            let has_class = |class| authorization.agent_classes.iter().any(|c| c == class);
            public |= has_class(PUBLIC);
            let mut agent = has_class(PUBLIC);
            if let Some(webid) = request.agent {
                agent |= has_class(AUTHENTICATED)
                    || authorization.agents.iter().any(|named| named == webid);
                for group in &authorization.agent_groups {
                    match groups.has_member(group, webid) {
                        Some(member) => agent |= member,
                        None if result.missing_groups.contains(group) => {}
                        None => result.missing_groups.push(group.clone()),
                    }
                }
            }
            if agent {
                result.agent_grants.push(authorization.name.clone());
            }
            if request
                .origin
                .is_some_and(|origin| authorization.origins.iter().any(|o| o == origin))
            {
                result.origin_grants.push(authorization.name);
            }
        }
        result.granted = !result.agent_grants.is_empty()
            && (request.origin.is_none() || public || !result.origin_grants.is_empty());
        result
    }
}

fn is_dot_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
        "." | ".."
    )
}

/// Who asks for access.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Request<'a> {
    /// The `WebID` of the signed-in agent, or `None` for an anonymous request.
    pub agent: Option<&'a str>,
    /// The value of the `Origin` header, if the request has one.
    pub origin: Option<&'a str>,
}

/// The result of a local evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// Whether the mode is granted.
    pub granted: bool,
    /// The authorizations that allow the mode for the agent. If this is not empty
    /// and the mode is not granted, the origin was refused.
    pub agent_grants: Vec<RdfTerm>,
    /// The authorizations that allow the mode for the origin of the request.
    pub origin_grants: Vec<RdfTerm>,
    /// Groups that could allow the mode, but whose documents were not supplied.
    pub missing_groups: Vec<String>,
}

/// The documents that list the members of groups.
#[derive(Clone, Debug, Default)]
pub struct Groups {
    documents: HashMap<String, Graph>,
}

impl Groups {
    /// Adds a group document by the URL it was read from. A group is looked up only
    /// in the document at its own URL, so no other document can add a member.
    pub fn insert(&mut self, url: &str, document: Graph) {
        self.documents.insert(url.to_owned(), document);
    }

    /// Whether the document of a group lists an agent through `vcard:hasMember`, or
    /// `None` if that document was not supplied.
    #[must_use]
    pub fn has_member(&self, group: &str, agent: &str) -> Option<bool> {
        let url = group.split_once('#').map_or(group, |(url, _)| url);
        self.documents
            .get(url)
            .map(|document| document.contains(group, HAS_MEMBER, agent))
    }
}
