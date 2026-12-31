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
const AUXILIARY: [&str; 2] = ["acl", "describedby"];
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
    /// and about what belongs to a resource.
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
/// A resource is recorded as [`Kind::Absent`] only if what named it before was read now and no
/// longer leads to it, or is gone too. A listing that can be incomplete proves nothing about what
/// it leaves out.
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
        let gone = walk.gone(earlier);
        for kept in walk.detached(earlier, &gone) {
            walk.found.insert(kept.resource.clone(), kept);
        }
        for resource in gone {
            let tombstone = Observation::new(resource.clone(), Kind::Absent, exported_at);
            walk.found.insert(resource, tombstone);
        }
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
    /// The auxiliary resources that each resource names, by the URL of the latter.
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
        for (subject, targets) in core::mem::take(&mut self.named) {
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

    /// The resources that the archive holds as live and that are gone.
    fn gone(&self, earlier: &Archive) -> BTreeSet<String> {
        let open: Vec<&Observation> = earlier
            .observations()
            .filter(|o| o.is_live() && !self.found.contains_key(&o.resource))
            .collect();
        // A resource that is not read now is kept only if something that names it may still hold
        // it: a resource that could not be read, a listing or a link that may be incomplete, or
        // a resource that is kept in turn. Resources that name each other without such a source
        // are not kept, so a cycle of them does not stop an export.
        // A container that the archive says lists a resource also names it, though the profile
        // does not oblige an export to state a parent.
        let listers = listers(earlier);
        let mut kept = BTreeSet::new();
        loop {
            let before = kept.len();
            for observation in &open {
                let resource = &observation.resource;
                if kept.contains(resource) || self.missing.contains(resource) {
                    continue;
                }
                let mut names = named_by(observation);
                let listed = listers.get(resource.as_str());
                names.extend(listed.into_iter().flatten().map(|by| (*by, false)));
                if names.iter().any(|(by, is_auxiliary)| {
                    self.uncertain(by, *is_auxiliary) || kept.contains(*by)
                }) {
                    kept.insert(resource.clone());
                }
            }
            if kept.len() == before {
                break;
            }
        }
        open.iter()
            .map(|observation| observation.resource.clone())
            .filter(|resource| !kept.contains(resource))
            .collect()
    }

    /// Whether what `by` says about the resource it names is in doubt: `by` was not read, or its
    /// listing or its links may hold more than was read.
    fn uncertain(&self, by: &str, is_auxiliary: bool) -> bool {
        match self.found.get(by) {
            Some(found) if found.kind == Kind::Unreadable => true,
            Some(_) if is_auxiliary => self.doubtful.contains(by),
            Some(_) => self.partial.contains(by),
            None => false,
        }
    }

    /// The resources that are kept, and whose place the archive must state anew. One that belonged
    /// to a resource that is gone, or lay in one, gets an observation without that place. One
    /// without a parent gets the container that listed it, since the new observation of that
    /// container can be without its members.
    fn detached(&self, earlier: &Archive, gone: &BTreeSet<String>) -> Vec<Observation> {
        let kept = earlier.observations().filter(|observation| {
            let resource = &observation.resource;
            observation.is_live() && !self.found.contains_key(resource) && !gone.contains(resource)
        });
        let listers = listers(earlier);
        let detached = kept.filter_map(|observation| {
            let listed = listers.get(observation.resource.as_str());
            let stated = observation.parent.as_deref().into_iter();
            let parent = stated
                .chain(listed.into_iter().flatten().copied())
                .find(|by| !gone.contains(*by));
            let auxiliary = observation.auxiliary.clone();
            let kept = Observation {
                auxiliary: auxiliary.filter(|auxiliary| !gone.contains(&auxiliary.subject)),
                parent: parent.map(str::to_owned),
                ..observation.clone()
            };
            (!kept.says_the_same(observation)).then_some(kept)
        });
        detached.collect()
    }
}

/// The containers that `earlier` says list each resource, by the URL of the resource.
fn listers(earlier: &Archive) -> BTreeMap<&str, Vec<&str>> {
    let mut listers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for container in earlier.observations() {
        for member in &container.contains {
            let by = listers.entry(member).or_default();
            by.push(&container.resource);
        }
    }
    listers
}

/// The resources that name `observation`: its container, and the resource that it describes
/// or that it is a link target of, with whether the name is an auxiliary link.
fn named_by(observation: &Observation) -> Vec<(&str, bool)> {
    let parent = observation.parent.as_deref().map(|by| (by, false));
    let auxiliary = observation
        .auxiliary
        .as_ref()
        .map(|auxiliary| (auxiliary.subject.as_str(), true));
    parent.into_iter().chain(auxiliary).collect()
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
/// pages, or if it says what a container of a name holds that the client does not know.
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
    use purrack_exchange::{Clock, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime};
    use purrack_solid::Client;

    use super::{ExportOptions, export};
    use crate::fold::{ExportFacts, append};
    use crate::observation::{Content, Kind, Observation};
    use crate::read::Archive;

    const ROOT: &str = "https://pod.test/";
    const FOLDER: &str = "https://pod.test/d/";
    const MEMBER: &str = "https://pod.test/d/x";

    /// A server whose root lists a container that it refuses to give.
    struct Refusing;

    impl Fetch for Refusing {
        fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
            let listing = format!("<{ROOT}> <http://www.w3.org/ns/ldp#contains> <{FOLDER}> .");
            let is_root = request.url == ROOT;
            Ok(Fetched {
                status: if is_root { 200 } else { 403 },
                headers: vec![("content-type".to_owned(), "text/turtle".to_owned())],
                final_url: None,
                body: if is_root {
                    listing.into_bytes()
                } else {
                    Vec::new()
                },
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

    #[test]
    fn a_member_without_a_stated_parent_is_kept_if_its_container_cannot_be_read() {
        // The profile lets an archive of another program state the members alone.
        let container = |url: &str, member: &str| Observation {
            contains: vec![member.to_owned()],
            content: Content::Graph(Vec::new()),
            ..Observation::new(url.to_owned(), Kind::Container, 0)
        };
        let member = Observation {
            media_type: Some(b"text/plain".to_vec()),
            content: Content::Bytes(b"x".to_vec()),
            ..Observation::new(MEMBER.to_owned(), Kind::NonRdf, 0)
        };
        let (root, folder) = (container(ROOT, FOLDER), container(FOLDER, MEMBER));
        let facts = ExportFacts {
            export: "urn:x:first",
            agent: "urn:x:agent",
            root: ROOT,
            exported_at: 0,
            complete: true,
        };
        let mut bytes = Vec::new();
        append(&mut bytes, facts, &[&root, &folder, &member]).expect("an archive");
        let options = ExportOptions {
            export: "urn:x:second",
            agent: "urn:x:agent",
            max_resources: 10,
        };
        let client = Client::new(Refusing, Still);
        let found = export(&client, &Still, ROOT, &mut bytes, &options).expect("an export");
        assert!(found.appended && !found.complete);
        let archive = Archive::read(&bytes).expect("an archive");
        let kind = |url| archive.observation(url).map(|found| found.kind);
        assert_eq!(kind(FOLDER), Some(Kind::Unreadable));
        let member = archive.observation(MEMBER).expect("the member");
        assert_eq!(member.kind, Kind::NonRdf);
        assert_eq!(member.parent.as_deref(), Some(FOLDER));

        // The same answers again change nothing.
        let options = ExportOptions {
            export: "urn:x:third",
            ..options
        };
        let found = export(&client, &Still, ROOT, &mut bytes, &options).expect("an export");
        assert!(!found.appended);
    }
}
