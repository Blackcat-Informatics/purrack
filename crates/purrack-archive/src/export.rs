// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::collections::{BTreeMap, BTreeSet};

use purrack_exchange::{Clock, Fetch, FetchError};
use purrack_solid::{Client, Container, Member, ReadError, Resource, canonical_url};
use purrdf_iri::parse;
use purrdf_rdf::{RdfQuad, RdfTerm};

use crate::date::http_date;
use crate::error::ArchiveError;
use crate::fold::{ExportFacts, append};
use crate::graph::statements;
use crate::observation::{Auxiliary, Content, Kind, Observation};
use crate::read::Archive;

/// The link relations whose targets belong to the resource that names them.
const AUXILIARY: [&str; 2] = [ACL, "describedby"];
const ACL: &str = "acl";
/// The link relations of a listing that a server gives in pages.
const PAGES: [&str; 2] = ["next", "prev"];
const CONTAINS: &str = "http://www.w3.org/ns/ldp#contains";
const PARTIAL_CONTENT: u16 = 206;
const NOT_FOUND: u16 = 404;

/// What the caller decides about an export.
#[derive(Clone, Copy, Debug)]
pub struct ExportOptions<'a> {
    /// The name of the export, an absolute IRI that no earlier export of the archive has.
    pub export: &'a str,
    /// The IRI of the agent that makes the export, such as its WebID.
    pub agent: &'a str,
    /// The most resources that the export may ask for. An export that needs more fails.
    pub max_resources: usize,
}

/// What an export found.
#[derive(Clone, Debug)]
pub struct Exported {
    /// Whether the archive got a new export. It gets none if no resource changed.
    pub appended: bool,
    /// Whether each listed resource was read, and each statement about what a container holds
    /// and about what belongs to a resource, and each resource that the archive has as live.
    pub complete: bool,
    /// The number of resources with a new observation, those that are gone included.
    pub changed: usize,
    /// The resources that could not be read now, in the order of their URLs.
    pub unreadable: Vec<String>,
    /// The resources that the server names as members or as auxiliary resources, and that do
    /// not lie where the export looks. They are not in the archive.
    pub outside: Vec<String>,
}

/// Export the container `root` of a pod, with all that lies below it, to `archive`.
///
/// An empty `archive` becomes a new one. An archive of the same root gets one more export, which
/// holds an observation for each resource that changed. If none did, the archive stays as it is.
///
/// `clock` gives the times that the archive states. The same answers of the server at the same
/// times give the same bytes.
///
/// A resource that cannot be read is recorded as [`Kind::Unreadable`], and the export goes on.
/// A resource that the archive has and that this export did not read is recorded as
/// [`Kind::Absent`], unless its container or the resource that it belongs to may still name it.
/// The README of the crate states when that is so.
///
/// # Errors
/// [`ArchiveError`]. The archive is then as it was.
pub fn export<F: Fetch, C: Clock>(
    client: &Client<F, C>,
    clock: &impl Clock,
    root: &str,
    archive: &mut Vec<u8>,
    options: &ExportOptions<'_>,
) -> Result<Exported, ArchiveError> {
    check_container(root)?;
    for name in [options.export, options.agent] {
        if !parse(name).is_ok_and(|iri| iri.has_scheme()) {
            return Err(ArchiveError::Name {
                value: name.to_owned(),
            });
        }
    }
    let earlier = if archive.is_empty() {
        None
    } else {
        Some(Archive::read(archive)?)
    };
    let mut walk = Walk {
        client,
        clock,
        limit: options.max_resources,
        root: String::new(),
        asked: 0,
        found: BTreeMap::new(),
        named: BTreeMap::new(),
        doubtful: BTreeSet::new(),
        partial: BTreeSet::new(),
        missing: BTreeSet::new(),
        outside: BTreeSet::new(),
        complete: true,
    };
    walk.root(root)?;
    if let Some(earlier) = &earlier
        && earlier.root() != walk.root
    {
        return Err(ArchiveError::OtherRoot {
            archived: earlier.root().to_owned(),
            asked: walk.root,
        });
    }
    walk.members()?;
    walk.auxiliaries()?;
    let exported_at = now(clock)?;
    if let Some(earlier) = &earlier {
        let kept = walk.kept(earlier);
        walk.complete &= kept.is_empty();
        let placed = walk.placed(earlier, &kept);
        let open = earlier.observations().filter(|o| walk.is_open(o));
        let gone = open.filter(|o| !kept.contains_key(o.resource.as_str()));
        let gone = gone.map(|o| Observation::new(o.resource.clone(), Kind::Absent, exported_at));
        let new: Vec<Observation> = placed.into_iter().chain(gone).collect();
        let new = new.into_iter().map(|o| (o.resource.clone(), o));
        walk.found.extend(new);
    }
    let unreadable = walk.found.values().filter(|o| o.kind == Kind::Unreadable);
    let unreadable: Vec<String> = unreadable.map(|o| o.resource.clone()).collect();
    let complete = walk.complete && unreadable.is_empty();
    let changed: Vec<&Observation> = walk
        .found
        .values()
        .filter(|observation| {
            let before = earlier
                .as_ref()
                .and_then(|earlier| earlier.observation(&observation.resource));
            before.is_none_or(|before| !before.says_the_same(observation))
        })
        .collect();
    if !changed.is_empty() {
        let facts = ExportFacts {
            export: options.export,
            agent: options.agent,
            root: &walk.root,
            exported_at,
            complete,
        };
        append(archive, facts, &changed)?;
    }
    Ok(Exported {
        appended: !changed.is_empty(),
        complete,
        changed: changed.len(),
        unreadable,
        outside: walk.outside.into_iter().collect(),
    })
}

/// Refuse a URL that names no container.
pub(crate) fn check_container(url: &str) -> Result<(), ArchiveError> {
    if url.ends_with('/') && !url.contains(['?', '#']) {
        return Ok(());
    }
    Err(ArchiveError::NotContainer {
        url: url.to_owned(),
    })
}

fn now(clock: &impl Clock) -> Result<u64, ArchiveError> {
    let now = clock.now().map_err(ArchiveError::Clock)?;
    Ok(now.micros())
}

struct Walk<'a, F, C, T> {
    client: &'a Client<F, C>,
    clock: &'a T,
    limit: usize,
    /// The URL of the root as it answered.
    root: String,
    asked: usize,
    found: BTreeMap<String, Observation>,
    /// The auxiliary resources that each resource names, by the URL of the latter. A resource
    /// that is not a key here is one whose links are not known.
    named: BTreeMap<String, Vec<(&'static str, String)>>,
    /// The resources whose field `Link` can name more than was read.
    doubtful: BTreeSet<String>,
    /// The containers that can hold more than was read.
    partial: BTreeSet<String>,
    /// The auxiliary resources that a resource names and that the server does not have.
    missing: BTreeSet<String>,
    outside: BTreeSet<String>,
    complete: bool,
}

impl<F: Fetch, C: Clock, T: Clock> Walk<'_, F, C, T> {
    fn count(&mut self) -> Result<(), ArchiveError> {
        if self.asked == self.limit {
            return Err(ArchiveError::Limit { limit: self.limit });
        }
        self.asked += 1;
        Ok(())
    }

    fn root(&mut self, asked: &str) -> Result<(), ArchiveError> {
        self.count()?;
        let failed = |error| ArchiveError::Root(Box::new(error));
        let resource = self.client.get_rdf(asked).map_err(failed)?;
        check_container(resource.url())?;
        resource.url().clone_into(&mut self.root);
        let listing = listing(&resource).map_err(failed)?;
        let time = now(self.clock)?;
        self.container(&resource, listing, None, time);
        Ok(())
    }

    /// Read what each container lists, and the containers in it in turn.
    fn members(&mut self) -> Result<(), ArchiveError> {
        let mut containers = vec![self.root.clone()];
        while let Some(parent) = containers.pop() {
            let members = self.found.get(&parent).map(|o| o.contains.clone());
            for url in members.unwrap_or_default() {
                self.count()?;
                let is_container = url.ends_with('/');
                let answer = if is_container {
                    self.client.get_rdf(&url)
                } else {
                    self.client.get(&url)
                };
                let time = now(self.clock)?;
                match answer {
                    Ok(resource) if !is_whole(&resource, &url) => {
                        let status = Some(u64::from(resource.status()));
                        self.unreadable(url, status, Some(&parent), None, time);
                    }
                    Ok(resource) if is_container => {
                        if let Ok(listing) = listing(&resource) {
                            self.container(&resource, listing, Some(&parent), time);
                            containers.push(url);
                        } else {
                            let status = Some(u64::from(resource.status()));
                            self.unreadable(url, status, Some(&parent), None, time);
                        }
                    }
                    Ok(resource) => {
                        self.links(&resource);
                        let mut observation = observed(&resource, time);
                        observation.parent = Some(parent.clone());
                        self.found.insert(url, observation);
                    }
                    Err(error) => {
                        self.unreadable(url, status(&error), Some(&parent), None, time);
                    }
                }
            }
        }
        Ok(())
    }

    /// Read the auxiliary resources below the root. The first resource that names one, in the
    /// order of the URLs, is the one that it belongs to.
    fn auxiliaries(&mut self) -> Result<(), ArchiveError> {
        for (subject, targets) in self.named.clone() {
            for (relation, target) in targets {
                let auxiliary = Some(Auxiliary {
                    subject: subject.clone(),
                    relation: relation.to_owned(),
                });
                if let Some(found) = self.found.get_mut(&target) {
                    // A server can also list an auxiliary resource as a member.
                    if found.auxiliary.is_none()
                        && found.kind != Kind::Container
                        && target != subject
                    {
                        found.auxiliary = auxiliary;
                    }
                    continue;
                }
                if !target.starts_with(&self.root) || target.ends_with('/') {
                    // It can be a resource below the root in a spelling that the client does not know.
                    self.doubtful.insert(subject.clone());
                    self.outside.insert(target);
                    continue;
                }
                self.count()?;
                let answer = self.client.get(&target);
                let time = now(self.clock)?;
                match answer {
                    Ok(resource) if is_whole(&resource, &target) => {
                        let mut observation = observed(&resource, time);
                        observation.auxiliary = auxiliary;
                        self.found.insert(target, observation);
                    }
                    Ok(resource) => {
                        let status = Some(u64::from(resource.status()));
                        self.unreadable(target, status, None, auxiliary, time);
                    }
                    // A server names the place of a document that nobody wrote yet.
                    Err(ReadError::Status(resource))
                        if resource.status() == NOT_FOUND && resource.url() == target =>
                    {
                        self.missing.insert(target);
                    }
                    Err(error) => self.unreadable(target, status(&error), None, auxiliary, time),
                }
            }
        }
        Ok(())
    }

    fn container(
        &mut self,
        resource: &Resource,
        listing: Container,
        parent: Option<&str>,
        time: u64,
    ) {
        self.links(resource);
        let content = statements(resource).map_or(Content::None, Content::Graph);
        // Statements that the archive cannot hold are left out, and the export says so.
        let is_whole = matches!(&content, Content::Graph(quads)
            if listing.misplaced.is_empty() && is_whole_listing(resource, &listing.members, quads));
        if !is_whole {
            self.complete = false;
            self.partial.insert(resource.url().to_owned());
        }
        self.outside.extend(listing.misplaced);
        let members = listing.members.into_iter().map(|member| member.url);
        let url = resource.url().to_owned();
        let observation = Observation {
            parent: parent.map(str::to_owned),
            contains: members.collect(),
            content,
            ..with_fields(resource, Kind::Container, time)
        };
        self.found.insert(url, observation);
    }

    fn unreadable(
        &mut self,
        url: String,
        status: Option<u64>,
        parent: Option<&str>,
        auxiliary: Option<Auxiliary>,
        time: u64,
    ) {
        let observation = Observation {
            status,
            parent: parent.map(str::to_owned),
            auxiliary,
            ..Observation::new(url.clone(), Kind::Unreadable, time)
        };
        self.found.insert(url, observation);
    }

    /// Keep the auxiliary resources that `resource` names.
    fn links(&mut self, resource: &Resource) {
        let mut certain = resource.link_faults().is_empty();
        let mut targets = Vec::new();
        for relation in AUXILIARY {
            match resource.related(relation) {
                Ok(urls) => targets.extend(urls.into_iter().map(|url| {
                    // The spelling of the client, in which each other URL here is.
                    (relation, canonical_url(&url).unwrap_or(url))
                })),
                Err(_) => certain = false,
            }
        }
        if !certain {
            self.complete = false;
            self.doubtful.insert(resource.url().to_owned());
        }
        self.named.insert(resource.url().to_owned(), targets);
    }

    /// Whether the archive has the resource as live and this export did not read it.
    fn is_open(&self, observation: &Observation) -> bool {
        observation.is_live() && !self.found.contains_key(&observation.resource)
    }

    /// The open resources that may still be there, each with whether its new observation must
    /// state its container. Each other open resource is gone.
    ///
    /// Each resource is added after what may name it, so resources that name each other are not
    /// kept for that alone, and what the new observations state leads from the root to each.
    fn kept<'e>(&self, earlier: &'e Archive) -> BTreeMap<&'e str, bool> {
        let members = members(earlier);
        let mut open: Vec<_> = earlier
            .observations()
            .filter(|o| self.is_open(o) && !self.missing.contains(&o.resource))
            .map(|o| (o, self.container_of(earlier, &o.resource)))
            .collect();
        let mut kept = BTreeMap::new();
        loop {
            let before = open.len();
            open.retain(|(observation, container)| {
                let resource = observation.resource.as_str();
                let in_container = members.contains(resource) && self.may_hold(container, &kept);
                if in_container || self.may_link(observation, &kept) {
                    kept.insert(resource, in_container);
                    return false;
                }
                true
            });
            if open.len() < before {
                continue;
            }
            // No earlier observation had the next one as a member, and nothing else leads to it.
            let next = open.iter().position(|(_, by)| self.may_hold(by, &kept));
            let Some(next) = next else {
                return kept;
            };
            let (observation, _) = open.remove(next);
            kept.insert(&observation.resource, true);
        }
    }

    /// The container that a resource lies in: the nearest one above it that this export read or
    /// that the archive has as live, or else the root.
    fn container_of(&self, earlier: &Archive, resource: &str) -> String {
        let inside = resource.strip_suffix('/').unwrap_or(resource);
        let above = inside
            .rmatch_indices('/')
            .filter_map(|(at, _)| inside.get(..=at));
        let mut known = above.filter(|url| {
            let is_live = earlier.observation(url).is_some_and(Observation::is_live);
            url.starts_with(&self.root) && (is_live || self.found.contains_key(*url))
        });
        known.next().unwrap_or(&self.root).to_owned()
    }

    /// Whether `container` may hold more than this export read.
    fn may_hold(&self, container: &str, kept: &BTreeMap<&str, bool>) -> bool {
        self.found.get(container).map_or_else(
            || kept.contains_key(container),
            |found| found.kind == Kind::Unreadable || self.partial.contains(container),
        )
    }

    /// Whether `observation` is of an access control document, and the resource that it governed
    /// was read and names another one. A resource has one such document. A name that this export
    /// did not ask for can be another spelling of the same one, and says nothing.
    fn is_replaced(&self, observation: &Observation) -> bool {
        let auxiliary = observation.auxiliary.as_ref();
        let auxiliary = auxiliary.filter(|by| by.relation.eq_ignore_ascii_case(ACL));
        let named = auxiliary.and_then(|by| self.named.get(&by.subject));
        let documents = named.into_iter().flatten().filter(|(by, _)| *by == ACL);
        let documents: Vec<&String> = documents.map(|(_, url)| url).collect();
        let is_asked = |url: &&String| self.found.contains_key(*url) || self.missing.contains(*url);
        documents.iter().any(is_asked) && !documents.contains(&&observation.resource)
    }

    /// Whether the resource that `observation` belongs to may still name it.
    fn may_link(&self, observation: &Observation, kept: &BTreeMap<&str, bool>) -> bool {
        let Some(auxiliary) = &observation.auxiliary else {
            return false;
        };
        let subject = auxiliary.subject.as_str();
        let is_read = |relation: &str| relation.eq_ignore_ascii_case(&auxiliary.relation);
        subject != observation.resource
            && !self.is_replaced(observation)
            && self.found.get(subject).map_or_else(
                || kept.contains_key(subject),
                |found| {
                    found.kind == Kind::Unreadable
                        || self.doubtful.contains(subject)
                        || !self.named.contains_key(subject)
                        || !AUXILIARY.into_iter().any(is_read)
                },
            )
    }

    /// The new observations that places call for: of each kept resource whose place changed, and
    /// of each resource that was read by one name while the other may still hold.
    fn placed(&self, earlier: &Archive, kept: &BTreeMap<&str, bool>) -> Vec<Observation> {
        let members = members(earlier);
        let mut placed = Vec::new();
        for before in earlier.observations().filter(|o| o.is_live()) {
            let resource = before.resource.as_str();
            let container = self.container_of(earlier, resource);
            let is_held = self.may_hold(&container, kept);
            let container = is_held.then_some(container);
            let auxiliary = before.auxiliary.clone();
            if let Some(found) = self.found.get(resource) {
                let mut now = found.clone();
                if now.parent.is_none() && resource != self.root && members.contains(resource) {
                    now.parent = container;
                }
                if now.auxiliary.is_none() && now.kind != Kind::Container {
                    now.auxiliary = auxiliary.filter(|_| self.may_link(before, kept));
                }
                if !now.says_the_same(found) {
                    placed.push(now);
                }
            } else if let Some(states_container) = kept.get(resource) {
                let is_stated = *states_container || members.contains(resource);
                // The role stays while the subject is there: an access control document must not
                // become an ordinary member. One that another replaced governs nothing.
                let is_replaced = self.is_replaced(before);
                let is_there = |by: &str| {
                    !is_replaced && (self.found.contains_key(by) || kept.contains_key(by))
                };
                let now = Observation {
                    parent: container.filter(|_| is_stated),
                    auxiliary: auxiliary.filter(|auxiliary| is_there(&auxiliary.subject)),
                    ..before.clone()
                };
                if !now.says_the_same(before) {
                    placed.push(now);
                }
            }
        }
        placed
    }
}

/// The resources that the archive has as members of a container: those that state a parent, and
/// those that a listing names.
pub(crate) fn members(archive: &Archive) -> BTreeSet<&str> {
    let live = archive.observations().filter(|o| o.is_live());
    let members = live.flat_map(|observation| {
        let stated = observation.parent.is_some();
        let stated = stated.then_some(observation.resource.as_str());
        let listed = observation.contains.iter().map(String::as_str);
        stated.into_iter().chain(listed)
    });
    members.collect()
}

fn listing(resource: &Resource) -> Result<Container, ReadError> {
    Ok(Container::read(&*resource.dataset()?, resource.url()))
}

/// Whether an answer is the whole of the resource `url`. The host can follow a redirect, and then
/// the answer is another resource.
fn is_whole(resource: &Resource, url: &str) -> bool {
    resource.url() == url && resource.status() != PARTIAL_CONTENT
}

/// Whether a listing states all that the container holds. It does not if the server gives it in
/// pages, if a malformed field `Link` can hide that, or if it says what a container of a name holds
/// that the client does not know.
fn is_whole_listing(resource: &Resource, members: &[Member], quads: &[RdfQuad]) -> bool {
    let has_pages = PAGES.iter().any(|relation| {
        let pages = resource.related(relation);
        pages.map_or(true, |pages| !pages.is_empty())
    });
    // A server can also state what a container in this one holds.
    let is_known = |subject: &RdfTerm| match subject {
        RdfTerm::Iri(iri) if !iri.contains('#') => canonical_url(iri).is_some_and(|url| {
            url == resource.url() || members.iter().any(|member| member.url == url)
        }),
        _ => false,
    };
    let mut contains = quads.iter().filter(|quad| quad.predicate == CONTAINS);
    !has_pages
        && resource.link_faults().is_empty()
        && resource.status() != PARTIAL_CONTENT
        && contains.all(|quad| is_known(&quad.subject) && matches!(quad.object, RdfTerm::Iri(_)))
}

/// The status of the answer behind an error, if one came.
fn status(error: &ReadError) -> Option<u64> {
    match error {
        ReadError::Status(resource) => Some(u64::from(resource.status())),
        ReadError::Exchange {
            failure: FetchError::TooLarge { response, .. },
            ..
        } => Some(u64::from(response.status)),
        _ => None,
    }
}

/// An observation of `resource` with its header fields.
fn with_fields(resource: &Resource, kind: Kind, time: u64) -> Observation {
    let field = |name| {
        let value = resource.header(name).filter(|value| !value.is_empty());
        value.map(|value| value.as_bytes().to_owned())
    };
    Observation {
        media_type: field("content-type"),
        entity_tag: field("etag"),
        last_modified: resource.header("last-modified").and_then(http_date),
        ..Observation::new(resource.url().to_owned(), kind, time)
    }
}

/// The observation of a resource that is no container.
fn observed(resource: &Resource, time: u64) -> Observation {
    if let Some(quads) = statements(resource) {
        return Observation {
            content: Content::Graph(quads),
            ..with_fields(resource, Kind::Rdf, time)
        };
    }
    let observation = with_fields(resource, Kind::NonRdf, time);
    if observation.media_type.is_none() {
        // The archive keeps bytes only with the media type that the server states.
        return Observation {
            status: Some(u64::from(resource.status())),
            ..Observation::new(resource.url().to_owned(), Kind::Unreadable, time)
        };
    }
    Observation {
        content: Content::Bytes(resource.body().to_owned()),
        ..observation
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use purrack_exchange::{Clock, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime};
    use purrack_solid::Client;

    use super::{ExportOptions, Exported, export};
    use crate::fold::{ExportFacts, append};
    use crate::observation::{Auxiliary, Content, Kind, Observation};
    use crate::read::Archive;

    const ROOT: &str = "https://pod.test/";
    const FOLDER: &str = "https://pod.test/d/";
    const OTHER: &str = "https://pod.test/m/";
    const MEMBER: &str = "https://pod.test/d/x";
    const NOTE: &str = "https://pod.test/note";

    /// A server that gives each of these containers with its members, and refuses all else.
    struct Listing(BTreeMap<&'static str, Vec<&'static str>>);

    impl Fetch for Listing {
        fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
            let members = self.0.get(request.url);
            let line =
                |member: &&str| format!("<> <http://www.w3.org/ns/ldp#contains> <{member}> .");
            let body = members.into_iter().flatten().map(line).collect::<String>();
            Ok(Fetched {
                status: if members.is_some() { 200 } else { 403 },
                headers: vec![("content-type".to_owned(), "text/turtle".to_owned())],
                final_url: None,
                body: body.into_bytes(),
            })
        }
    }

    #[derive(Clone, Copy)]
    struct Still;

    impl Clock for Still {
        fn now(&self) -> Result<UnixTime, Unavailable> {
            Ok(UnixTime::from_micros(0))
        }
    }

    fn container(url: &str, members: &[&str]) -> Observation {
        Observation {
            contains: members.iter().map(|url| (*url).to_owned()).collect(),
            content: Content::Graph(Vec::new()),
            ..Observation::new(url.to_owned(), Kind::Container, 0)
        }
    }

    fn file(url: &str) -> Observation {
        Observation {
            media_type: Some(b"text/plain".to_vec()),
            content: Content::Bytes(b"x".to_vec()),
            ..Observation::new(url.to_owned(), Kind::NonRdf, 0)
        }
    }

    /// An archive of another program with these observations.
    fn archive(found: &[&Observation]) -> Vec<u8> {
        let facts = ExportFacts {
            export: "urn:x:first",
            agent: "urn:x:agent",
            root: ROOT,
            exported_at: 0,
            complete: true,
        };
        let mut bytes = Vec::new();
        append(&mut bytes, facts, found).expect("an archive");
        bytes
    }

    fn again(server: &Listing, bytes: &mut Vec<u8>, name: &str) -> Exported {
        let options = ExportOptions {
            export: name,
            agent: "urn:x:agent",
            max_resources: 10,
        };
        let client = Client::new(server, Still);
        export(&client, &Still, ROOT, bytes, &options).expect("an export")
    }

    #[test]
    fn a_member_is_kept_with_its_container_whatever_parent_the_archive_states() {
        // The profile lets an archive of another program state the members alone, or a parent
        // that is gone, that the archive does not have, or that holds something else.
        let (root, folder) = (
            container(ROOT, &[FOLDER, OTHER]),
            container(FOLDER, &[MEMBER]),
        );
        let other = container(OTHER, &[]);
        let gone = Observation::new(format!("{ROOT}gone/"), Kind::Absent, 0);
        let server = Listing(BTreeMap::from([
            (ROOT, vec![FOLDER, OTHER]),
            (OTHER, vec![]),
        ]));
        for stated in [None, Some("gone/"), Some("never/"), Some("d"), Some("m/")] {
            let member = Observation {
                parent: stated.map(|name| format!("{ROOT}{name}")),
                ..file(MEMBER)
            };
            let mut bytes = archive(&[&root, &folder, &other, &gone, &member]);
            let found = again(&server, &mut bytes, "urn:x:second");
            assert!(found.appended && !found.complete);
            let archive = Archive::read(&bytes).expect("an archive");
            let kind = |url| archive.observation(url).map(|found| found.kind);
            assert_eq!(kind(FOLDER), Some(Kind::Unreadable));
            let member = archive.observation(MEMBER).expect("the member");
            assert_eq!(member.kind, Kind::NonRdf, "{stated:?}");
            assert_eq!(member.parent.as_deref(), Some(FOLDER), "{stated:?}");

            // The same answers again change nothing.
            assert!(!again(&server, &mut bytes, "urn:x:third").appended);
        }
    }

    #[test]
    fn a_document_that_is_kept_for_its_container_alone_stays_the_document_of_its_subject() {
        let (root, folder) = (container(ROOT, &[FOLDER]), container(FOLDER, &[]));
        let place = Auxiliary {
            subject: FOLDER.to_owned(),
            relation: "acl".to_owned(),
        };
        let document = Observation {
            auxiliary: Some(place.clone()),
            ..file(MEMBER)
        };
        let mut bytes = archive(&[&root, &folder, &document]);
        // The folder names no document now, and its listing has a member that is not its own.
        let server = Listing(BTreeMap::from([(ROOT, vec![FOLDER]), (FOLDER, vec![NOTE])]));
        assert!(!again(&server, &mut bytes, "urn:x:second").complete);
        let archive = Archive::read(&bytes).expect("an archive");
        let document = archive.observation(MEMBER).expect("the document");
        assert_eq!(document.kind, Kind::NonRdf);
        assert_eq!(document.auxiliary.as_ref(), Some(&place));
    }

    #[test]
    fn a_resource_with_a_relation_that_no_export_reads_is_kept_with_its_subject() {
        let (root, note) = (container(ROOT, &[OTHER]), container(OTHER, &[]));
        let extra = Observation {
            auxiliary: Some(Auxiliary {
                subject: OTHER.to_owned(),
                relation: "timemap".to_owned(),
            }),
            ..file(NOTE)
        };
        let mut bytes = archive(&[&root, &note, &extra]);
        let kind = |bytes: &[u8]| {
            let archive = Archive::read(bytes).expect("an archive");
            archive.observation(NOTE).map(|found| found.kind)
        };
        let server = Listing(BTreeMap::from([(ROOT, vec![OTHER]), (OTHER, vec![])]));
        assert!(!again(&server, &mut bytes, "urn:x:second").complete);
        assert_eq!(kind(&bytes), Some(Kind::NonRdf));

        // It goes with the resource that it belongs to.
        let server = Listing(BTreeMap::from([(ROOT, vec![])]));
        assert!(again(&server, &mut bytes, "urn:x:third").complete);
        assert_eq!(kind(&bytes), Some(Kind::Absent));
    }
}
