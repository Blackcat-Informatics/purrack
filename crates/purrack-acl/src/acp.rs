// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Access Control Policy: access controls, policies, matchers and granted modes.

use std::collections::{BTreeSet, HashMap, HashSet};

use purrdf_rdf::RdfTerm;

use crate::ACP_RESOURCE_TYPE;
use crate::graph::{Error, Graph, Index, RDF_TYPE, is_iri};

const RESOURCE: &str = "http://www.w3.org/ns/solid/acp#resource";
const ACCESS_CONTROL: &str = "http://www.w3.org/ns/solid/acp#accessControl";
const MEMBER_ACCESS_CONTROL: &str = "http://www.w3.org/ns/solid/acp#memberAccessControl";
const ACCESS_CONTROL_TYPE: &str = "http://www.w3.org/ns/solid/acp#AccessControl";
const APPLY: &str = "http://www.w3.org/ns/solid/acp#apply";
const POLICY_TYPE: &str = "http://www.w3.org/ns/solid/acp#Policy";
const ALLOW: &str = "http://www.w3.org/ns/solid/acp#allow";
const DENY: &str = "http://www.w3.org/ns/solid/acp#deny";
const ALL_OF: &str = "http://www.w3.org/ns/solid/acp#allOf";
const ANY_OF: &str = "http://www.w3.org/ns/solid/acp#anyOf";
const NONE_OF: &str = "http://www.w3.org/ns/solid/acp#noneOf";
const MATCHER_TYPE: &str = "http://www.w3.org/ns/solid/acp#Matcher";
const AGENT: &str = "http://www.w3.org/ns/solid/acp#agent";
const CLIENT: &str = "http://www.w3.org/ns/solid/acp#client";
const ISSUER: &str = "http://www.w3.org/ns/solid/acp#issuer";
const VC: &str = "http://www.w3.org/ns/solid/acp#vc";
const LABEL: &str = "http://www.w3.org/2000/01/rdf-schema#label";
const COMMENT: &str = "http://www.w3.org/2000/01/rdf-schema#comment";

/// The agent value that matches every request.
pub const PUBLIC_AGENT: &str = "http://www.w3.org/ns/solid/acp#PublicAgent";
/// The agent value that matches a request with an agent.
pub const AUTHENTICATED_AGENT: &str = "http://www.w3.org/ns/solid/acp#AuthenticatedAgent";
/// The agent value that matches a creator of the resource.
pub const CREATOR_AGENT: &str = "http://www.w3.org/ns/solid/acp#CreatorAgent";
/// The agent value that matches an owner of the resource.
pub const OWNER_AGENT: &str = "http://www.w3.org/ns/solid/acp#OwnerAgent";
/// The client value that matches every request.
pub const PUBLIC_CLIENT: &str = "http://www.w3.org/ns/solid/acp#PublicClient";
/// The issuer value that matches every request.
pub const PUBLIC_ISSUER: &str = "http://www.w3.org/ns/solid/acp#PublicIssuer";

/// An access control resource: the record that connects a resource to its controls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessControlResource {
    /// The IRI or blank node that names the record.
    pub name: RdfTerm,
    /// The controlled resources, from `acp:resource`.
    pub resources: Vec<String>,
    /// The access controls of the resource itself.
    pub access_controls: Vec<RdfTerm>,
    /// The access controls of everything below the resource.
    pub member_access_controls: Vec<RdfTerm>,
}

/// An access control: the policies that it applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessControl {
    /// The IRI or blank node that names the record.
    pub name: RdfTerm,
    /// The policies, from `acp:apply`.
    pub policies: Vec<RdfTerm>,
}

/// A policy: the modes it allows and denies, and the matchers that decide if it applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The IRI or blank node that names the record.
    pub name: RdfTerm,
    /// The IRIs of the allowed modes. ACP defines none of its own.
    pub allow: Vec<String>,
    /// The IRIs of the denied modes.
    pub deny: Vec<String>,
    /// Matchers that must all be satisfied.
    pub all_of: Vec<RdfTerm>,
    /// Matchers of which one must be satisfied.
    pub any_of: Vec<RdfTerm>,
    /// Matchers of which none may be satisfied.
    pub none_of: Vec<RdfTerm>,
}

/// A matcher. A value that is not an IRI is kept, because an attribute with a value
/// restricts the matcher even if no request can match it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matcher {
    /// The IRI or blank node that names the record.
    pub name: RdfTerm,
    /// The agents, from `acp:agent`.
    pub agents: Vec<RdfTerm>,
    /// The clients, from `acp:client`.
    pub clients: Vec<RdfTerm>,
    /// The identity providers, from `acp:issuer`.
    pub issuers: Vec<RdfTerm>,
    /// The types of verifiable credential, from `acp:vc`.
    pub credentials: Vec<RdfTerm>,
    /// Other properties, which can be attributes that this crate does not know. The
    /// type, `rdfs:label` and `rdfs:comment` are not listed.
    pub other: Vec<(String, RdfTerm)>,
}

/// A document with access control resources.
#[derive(Clone, Debug, Default)]
pub struct AcrDocument {
    graph: Graph,
}

impl AcrDocument {
    /// Reads a Turtle document. `base` is the URL it was read from.
    ///
    /// # Errors
    ///
    /// [`Error::Parse`] if the bytes are not Turtle.
    pub fn from_turtle(bytes: &[u8], base: &str) -> Result<Self, Error> {
        Graph::from_turtle(bytes, base).map(|graph| Self { graph })
    }

    /// Writes the document as Turtle.
    ///
    /// # Errors
    ///
    /// [`Error::TripleTerm`] if a statement has a triple term, and [`Error::Write`] if a term
    /// is not valid in RDF.
    pub fn to_turtle(&self) -> Result<Vec<u8>, Error> {
        self.graph.to_turtle()
    }

    /// All statements of the document.
    #[must_use]
    pub const fn graph(&self) -> &Graph {
        &self.graph
    }

    /// The typed records of the document.
    #[must_use]
    pub fn view(&self) -> View<'_> {
        View {
            index: self.graph.index(),
        }
    }

    /// Adds an access control resource.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] if the name is a literal or a triple term, and
    /// [`Error::NameInUse`] if the document already describes it. The other
    /// `insert` methods return the same errors.
    pub fn insert_resource(&mut self, record: &AccessControlResource) -> Result<(), Error> {
        let properties = iris(RESOURCE, &record.resources)
            .chain(terms(ACCESS_CONTROL, &record.access_controls))
            .chain(terms(MEMBER_ACCESS_CONTROL, &record.member_access_controls));
        self.graph
            .describe(&record.name, ACP_RESOURCE_TYPE, properties)
    }

    /// Adds an access control.
    ///
    /// # Errors
    ///
    /// As for [`AcrDocument::insert_resource`].
    pub fn insert_access_control(&mut self, record: &AccessControl) -> Result<(), Error> {
        let properties = terms(APPLY, &record.policies);
        self.graph
            .describe(&record.name, ACCESS_CONTROL_TYPE, properties)
    }

    /// Adds a policy.
    ///
    /// # Errors
    ///
    /// As for [`AcrDocument::insert_resource`].
    pub fn insert_policy(&mut self, record: &Policy) -> Result<(), Error> {
        let properties = iris(ALLOW, &record.allow)
            .chain(iris(DENY, &record.deny))
            .chain(terms(ALL_OF, &record.all_of))
            .chain(terms(ANY_OF, &record.any_of))
            .chain(terms(NONE_OF, &record.none_of));
        self.graph.describe(&record.name, POLICY_TYPE, properties)
    }

    /// Adds a matcher.
    ///
    /// # Errors
    ///
    /// As for [`AcrDocument::insert_resource`].
    pub fn insert_matcher(&mut self, record: &Matcher) -> Result<(), Error> {
        let other = record.other.iter().map(|(p, o)| (p.as_str(), o.clone()));
        let properties = terms(AGENT, &record.agents)
            .chain(terms(CLIENT, &record.clients))
            .chain(terms(ISSUER, &record.issuers))
            .chain(terms(VC, &record.credentials))
            .chain(other);
        self.graph.describe(&record.name, MATCHER_TYPE, properties)
    }
}

fn iris<'a>(
    predicate: &'a str,
    values: &'a [String],
) -> impl Iterator<Item = (&'a str, RdfTerm)> + 'a {
    values
        .iter()
        .map(move |value| (predicate, RdfTerm::iri(value.as_str())))
}

fn terms<'a>(
    predicate: &'a str,
    values: &'a [RdfTerm],
) -> impl Iterator<Item = (&'a str, RdfTerm)> + 'a {
    values.iter().map(move |value| (predicate, value.clone()))
}

/// The typed records of one document.
///
/// A record needs no `rdf:type`, because its use by another record states what it is.
#[derive(Debug)]
pub struct View<'a> {
    index: Index<'a>,
}

impl View<'_> {
    /// The records that name a controlled resource.
    #[must_use]
    pub fn resources(&self) -> Vec<AccessControlResource> {
        self.index
            .order
            .iter()
            .map(|name| AccessControlResource {
                name: (*name).clone(),
                resources: self.index.iris(name, RESOURCE),
                access_controls: self.index.terms(name, ACCESS_CONTROL),
                member_access_controls: self.index.terms(name, MEMBER_ACCESS_CONTROL),
            })
            .filter(|record| !record.resources.is_empty())
            .collect()
    }

    /// An access control, or `None` if the document says nothing about that name.
    #[must_use]
    pub fn access_control(&self, name: &RdfTerm) -> Option<AccessControl> {
        self.is_described(name).then(|| AccessControl {
            name: name.clone(),
            policies: self.index.terms(name, APPLY),
        })
    }

    /// A policy, or `None` if the document says nothing about that name.
    #[must_use]
    pub fn policy(&self, name: &RdfTerm) -> Option<Policy> {
        self.is_described(name).then(|| Policy {
            name: name.clone(),
            allow: self.index.iris(name, ALLOW),
            deny: self.index.iris(name, DENY),
            all_of: self.index.terms(name, ALL_OF),
            any_of: self.index.terms(name, ANY_OF),
            none_of: self.index.terms(name, NONE_OF),
        })
    }

    /// A matcher, or `None` if the document says nothing about that name.
    #[must_use]
    pub fn matcher(&self, name: &RdfTerm) -> Option<Matcher> {
        const KNOWN: [&str; 7] = [AGENT, CLIENT, ISSUER, VC, RDF_TYPE, LABEL, COMMENT];
        self.is_described(name).then(|| Matcher {
            name: name.clone(),
            agents: self.index.terms(name, AGENT),
            clients: self.index.terms(name, CLIENT),
            issuers: self.index.terms(name, ISSUER),
            credentials: self.index.terms(name, VC),
            other: self
                .index
                .record(name)
                .iter()
                .filter(|(predicate, _)| !KNOWN.contains(predicate))
                .map(|(predicate, object)| ((*predicate).to_owned(), (*object).clone()))
                .collect(),
        })
    }

    fn is_described(&self, name: &RdfTerm) -> bool {
        !self.index.record(name).is_empty()
    }
}

/// The facts about a request that matchers test.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Context<'a> {
    /// The `WebID` of the agent, or `None` for an anonymous request.
    pub agent: Option<&'a str>,
    /// The identifier of the client application.
    pub client: Option<&'a str>,
    /// The identity provider that asserted the agent.
    pub issuer: Option<&'a str>,
    /// The owners of the resource.
    pub owners: &'a [&'a str],
    /// The creators of the resource.
    pub creators: &'a [&'a str],
    /// The types of the valid credentials presented. The caller verifies them.
    pub credentials: &'a [&'a str],
}

/// A document together with the resource whose access it controls.
#[derive(Clone, Copy, Debug)]
pub struct Controlled<'a> {
    /// The URL of the resource.
    pub resource: &'a str,
    /// The document that its `acl` link names.
    pub document: &'a AcrDocument,
}

/// The modes that the documents grant in a context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolution {
    /// The IRIs of the granted modes. No mode implies another.
    pub granted: BTreeSet<String>,
    /// The IRIs of the modes that a satisfied policy denies.
    pub denied: BTreeSet<String>,
    /// The names of the satisfied policies.
    pub satisfied: Vec<RdfTerm>,
    /// Access controls, policies and matchers that the documents name but do not
    /// describe, and matchers with a property that this crate does not know. If this
    /// is not empty, the server can grant more or fewer modes than `granted` lists.
    pub unresolved: Vec<RdfTerm>,
}

/// Resolves the modes granted on a resource.
///
/// `own` is the resource with its document. `ancestors` are the containers above it,
/// which contribute their member access controls. The order of the ancestors has no
/// effect. A record counts only if its `acp:resource` is the resource given with its
/// document.
#[must_use]
pub fn resolve(
    own: Controlled<'_>,
    ancestors: &[Controlled<'_>],
    context: &Context<'_>,
) -> Resolution {
    let mut result = Resolution::default();
    collect(own, false, context, &mut result);
    for ancestor in ancestors {
        collect(*ancestor, true, context, &mut result);
    }
    let denied = &result.denied;
    result.granted.retain(|mode| !denied.contains(mode));
    result
}

/// Adds the allowed and denied modes of one document. A name can mean different
/// records in two documents, so each document resolves its own.
fn collect(from: Controlled<'_>, members: bool, context: &Context<'_>, result: &mut Resolution) {
    let view = from.document.view();
    let mut controls = Vec::new();
    let mut policies = Vec::new();
    let mut matchers = HashMap::new();
    for record in view.resources() {
        if !record.resources.iter().any(|url| url == from.resource) {
            continue;
        }
        controls.extend(if members {
            record.member_access_controls
        } else {
            record.access_controls
        });
    }
    for name in distinct(controls) {
        match view.access_control(&name) {
            Some(control) => policies.extend(control.policies),
            None => result.unresolved.push(name),
        }
    }
    for name in distinct(policies) {
        let Some(policy) = view.policy(&name) else {
            result.unresolved.push(name);
            continue;
        };
        let mut count = |names: &[RdfTerm]| {
            names
                .iter()
                .filter(|name| {
                    *matchers.entry((*name).clone()).or_insert_with(|| {
                        let matcher = view.matcher(name);
                        if matcher.as_ref().is_none_or(|m| !m.other.is_empty()) {
                            result.unresolved.push((*name).clone());
                        }
                        matcher.is_some_and(|matcher| matcher.is_satisfied(context))
                    })
                })
                .count()
        };
        let (all, any, none) = (
            count(&policy.all_of),
            count(&policy.any_of),
            count(&policy.none_of),
        );
        let has_condition = !(policy.all_of.is_empty() && policy.any_of.is_empty());
        if has_condition
            && none == 0
            && all == policy.all_of.len()
            && (any > 0 || policy.any_of.is_empty())
        {
            result.granted.extend(policy.allow);
            result.denied.extend(policy.deny);
            result.satisfied.push(name);
        }
    }
}

/// Each name once, in the order of the document.
fn distinct(names: Vec<RdfTerm>) -> impl Iterator<Item = RdfTerm> {
    let mut seen = HashSet::new();
    names
        .into_iter()
        .filter(move |name| seen.insert(name.clone()))
}

impl Matcher {
    /// Whether the matcher has an attribute, and a value of each attribute it has
    /// matches. The properties in [`Matcher::other`] are not tested.
    #[must_use]
    pub fn is_satisfied(&self, context: &Context<'_>) -> bool {
        let is = |value: &RdfTerm, actual: Option<&str>| actual.is_some_and(|a| is_iri(value, a));
        let agent = |value: &RdfTerm| {
            is_iri(value, PUBLIC_AGENT)
                || is(value, context.agent)
                || context.agent.is_some_and(|agent| {
                    is_iri(value, AUTHENTICATED_AGENT)
                        || (is_iri(value, CREATOR_AGENT) && context.creators.contains(&agent))
                        || (is_iri(value, OWNER_AGENT) && context.owners.contains(&agent))
                })
        };
        let client = |value: &RdfTerm| is_iri(value, PUBLIC_CLIENT) || is(value, context.client);
        let issuer = |value: &RdfTerm| is_iri(value, PUBLIC_ISSUER) || is(value, context.issuer);
        let credential = |value: &RdfTerm| context.credentials.iter().any(|c| is_iri(value, c));

        let is_empty = self.agents.is_empty()
            && self.clients.is_empty()
            && self.issuers.is_empty()
            && self.credentials.is_empty();
        !is_empty
            && (self.agents.is_empty() || self.agents.iter().any(agent))
            && (self.clients.is_empty() || self.clients.iter().any(client))
            && (self.issuers.is_empty() || self.issuers.iter().any(issuer))
            && (self.credentials.is_empty() || self.credentials.iter().any(credential))
    }
}
