// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Exports of a pod in memory, and restores of them into another one.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use purrack_archive::{
    Archive, ArchiveError, Content, ExportOptions, Exported, Kind, RestoreOutcome, Restored,
    export, restore,
};
use purrack_exchange::{Clock, Fetch, FetchError, Fetched, Fetching, Unavailable, UnixTime, Verb};
use purrack_solid::Client;
use purrack_write::Outcome;
use purrdf_rdf::ir::{CanonicalizationControl, SearchPolicy};
use purrdf_rdf::{RdfQuad, canonical_flat_nquads, flat_dataset_from_quads};

const OLD: &str = "https://old.test/pod/";
const NEW: &str = "https://new.test/";
const TURTLE: &str = "text/turtle";
const MODIFIED: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

/// The media type and the bytes of a resource.
type Stored = (Option<String>, Vec<u8>);

/// The kind, the media type and the content of a resource.
type Told = (Kind, Option<Vec<u8>>, Vec<u8>);

/// A server that keeps its resources in memory. It evaluates the conditions of a `PUT`, lists
/// containers, and names auxiliary resources by a suffix of its own.
struct Pod {
    root: &'static str,
    access: &'static str,
    description: &'static str,
    /// A container has no media type and no bytes of its own.
    resources: RefCell<BTreeMap<String, Stored>>,
    forbidden: RefCell<BTreeSet<String>>,
    /// A line of the field `Link` that each resource gets besides its own.
    link: Cell<Option<&'static str>>,
}

impl Pod {
    fn empty(root: &'static str, access: &'static str, description: &'static str) -> Self {
        Self {
            root,
            access,
            description,
            resources: RefCell::default(),
            forbidden: RefCell::default(),
            link: Cell::new(None),
        }
    }

    /// A pod with graphs, bytes, a description and two access control documents.
    fn filled(root: &'static str, access: &'static str, description: &'static str) -> Self {
        let pod = Self::empty(root, access, description);
        let rule = |container: &str| {
            format!(
                "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
                <{root}{container}{access}#owner> a acl:Authorization ;
                    acl:agent <https://agent.test/me> ;
                    acl:accessTo <{root}{container}> ; acl:default <{root}{container}> ;
                    acl:mode acl:Read, acl:Write, acl:Control ."
            )
        };
        let note = format!(
            "@prefix t: <https://terms.test/> .
            <{root}note> t:knows [ t:name \"Zoë\"@en ; t:age 7 ], [ t:name \"Zoë\"@fr ] ;
                t:in <{root}files/> ; t:text \"plain\", \"1\"^^t:Own ; t:see <https://else.test/> .
            _:other t:knows _:other ."
        );
        let about = format!("<{root}note> <https://terms.test/topic> <#cats> .");
        for (name, media_type, body) in [
            ("", "", Vec::new()),
            ("files/", "", Vec::new()),
            ("files/deep/", "", Vec::new()),
            ("note", TURTLE, note.into_bytes()),
            ("blank", TURTLE, Vec::new()),
            ("files/one", "image/x-test; a=\"b\"", vec![0xFF, 0x00, 0xC3]),
            ("files/two", "image/x-test", vec![0xFF, 0x00, 0xC3]),
            ("files/zero", "text/plain", Vec::new()),
            ("files/broken", TURTLE, b"<a> <b> .".to_vec()),
        ] {
            pod.put(&format!("{root}{name}"), media_type, body);
        }
        pod.put(
            &format!("{root}note{description}"),
            TURTLE,
            about.into_bytes(),
        );
        for container in ["", "files/"] {
            let url = format!("{root}{container}{access}");
            pod.put(&url, TURTLE, rule(container).into_bytes());
        }
        pod
    }

    fn put(&self, url: &str, media_type: &str, body: Vec<u8>) {
        let media_type = (!media_type.is_empty()).then(|| media_type.to_owned());
        let mut resources = self.resources.borrow_mut();
        resources.insert(url.to_owned(), (media_type, body));
    }

    fn remove(&self, name: &str) {
        let url = format!("{}{name}", self.root);
        let mut resources = self.resources.borrow_mut();
        resources.retain(|key, _| !key.starts_with(&url));
    }

    fn forbid(&self, name: &str) {
        let url = format!("{}{name}", self.root);
        self.forbidden.borrow_mut().insert(url);
    }

    fn is_auxiliary(&self, url: &str) -> bool {
        url.ends_with(self.access) || url.ends_with(self.description)
    }

    fn listing(&self, url: &str) -> Vec<u8> {
        let resources = self.resources.borrow();
        let members = resources.keys().filter(|member| {
            member.strip_prefix(url).is_some_and(|name| {
                let name = name.strip_suffix('/').unwrap_or(name);
                !name.is_empty() && !name.contains('/') && !self.is_auxiliary(member)
            })
        });
        let line = |member| format!("<{url}> <http://www.w3.org/ns/ldp#contains> <{member}> .\n");
        members.map(line).collect::<String>().into_bytes()
    }

    fn get(&self, url: &str) -> Fetched {
        let mut headers = Vec::new();
        let mut field = |name: &str, value: String| headers.push((name.to_owned(), value));
        if !self.is_auxiliary(url) {
            field("link", format!("<{url}{}>; rel=\"acl\"", self.access));
            field(
                "link",
                format!("<{url}{}>; rel=\"describedby\"", self.description),
            );
        }
        if url == self.root {
            let class = "http://www.w3.org/ns/pim/space#Storage";
            field("link", format!("<{class}>; rel=\"type\""));
        }
        if let Some(link) = self.link.get() {
            field("link", link.to_owned());
        }
        let resources = self.resources.borrow();
        let (status, body) = match resources.get(url) {
            _ if self.forbidden.borrow().contains(url) => (403, Vec::new()),
            None => (404, Vec::new()),
            Some(_) if url.ends_with('/') => {
                field("content-type", TURTLE.to_owned());
                (200, self.listing(url))
            }
            Some((media_type, body)) => {
                if let Some(media_type) = media_type {
                    field("content-type", media_type.clone());
                }
                field("etag", format!("W/\"{}\"", body.len()));
                field("last-modified", MODIFIED.to_owned());
                (200, body.clone())
            }
        };
        Fetched {
            status,
            headers,
            final_url: None,
            body,
        }
    }

    fn client(&self) -> Client<&Self, Ticks> {
        Client::new(self, Ticks::default())
    }

    fn export(&self, archive: &mut Vec<u8>, name: &str) -> Result<Exported, ArchiveError> {
        let options = ExportOptions {
            export: name,
            agent: "https://agent.test/me",
            max_resources: 100,
        };
        export(
            &self.client(),
            &Ticks::default(),
            self.root,
            archive,
            &options,
        )
    }

    /// The archive of a first export.
    fn archive(&self) -> Archive {
        let mut bytes = Vec::new();
        let _ = self.export(&mut bytes, "urn:x:first").expect("an export");
        Archive::read(&bytes).expect("an archive")
    }
}

impl Fetch for Pod {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        if request.verb == Verb::Get {
            return Ok(self.get(request.url));
        }
        assert_eq!(request.verb, Verb::Put);
        let field = |name| {
            let mut headers = request.headers.iter();
            headers
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value)
        };
        assert_eq!(field("if-none-match"), Some("*"), "{}", request.url);
        let exists = self.resources.borrow().contains_key(request.url);
        let status = if self.forbidden.borrow().contains(request.url) {
            403
        } else if exists {
            412
        } else {
            let media_type = field("content-type").unwrap_or_default();
            self.put(request.url, media_type, request.body.to_owned());
            201
        };
        Ok(Fetched {
            status,
            headers: Vec::new(),
            final_url: None,
            body: Vec::new(),
        })
    }
}

/// A clock that starts at the same time and moves by a millisecond with each reading.
#[derive(Clone, Default)]
struct Ticks(Cell<u64>);

impl Clock for Ticks {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        self.0.set(self.0.get() + 1_000);
        Ok(UnixTime::from_micros(1_800_000_000_000_000 + self.0.get()))
    }
}

fn canonical(quads: &[RdfQuad]) -> String {
    let dataset = flat_dataset_from_quads(quads).expect("a graph");
    let mut control = CanonicalizationControl::new(SearchPolicy::Finite(1_000), None);
    let document = canonical_flat_nquads(&dataset, &mut control).expect("a canonical form");
    document.nquads().to_owned()
}

/// What the archive holds of each resource, by its URL.
fn contents(archive: &Archive) -> BTreeMap<String, Told> {
    let observations = archive.observations().map(|found| {
        let content = match &found.content {
            Content::None => Vec::new(),
            Content::Graph(quads) => canonical(quads).into_bytes(),
            Content::Bytes(bytes) => bytes.clone(),
        };
        let entry = (found.kind, found.media_type.clone(), content);
        (found.resource.clone(), entry)
    });
    observations.collect()
}

fn outcome<'a>(restored: &'a [Restored], resource: &str) -> &'a RestoreOutcome {
    let mut found = restored.iter().filter(|one| one.resource == resource);
    &found.next().expect("a restored resource").outcome
}

#[test]
fn a_restored_pod_has_the_same_graphs_and_bytes_at_the_old_root_and_at_a_new_one() {
    let source = Pod::filled(OLD, ".acl", ".meta");
    let archive = source.archive();
    // The archive holds the pod: three containers, six resources, a description, two documents.
    let kinds = |kind| archive.observations().filter(|o| o.kind == kind).count();
    let counts = [Kind::Container, Kind::Rdf, Kind::NonRdf].map(kinds);
    assert_eq!(counts, [3, 5, 4]);
    let note = archive
        .observation("https://old.test/pod/note")
        .expect("the note");
    assert_eq!(note.last_modified, Some(784_111_777));
    assert_eq!(note.parent.as_deref(), Some(OLD));

    // The new server gives its auxiliary resources names of another form.
    for (root, access, description) in [(OLD, ".acl", ".meta"), (NEW, ",access", ",about")] {
        let target = Pod::empty(root, access, description);
        let restored = restore(&target.client(), &archive, root).expect("a restore");
        assert_eq!(restored.len(), 12);
        for one in &restored {
            let written = matches!(one.outcome, RestoreOutcome::Written);
            assert!(written, "{one:?}");
        }
        // The document of the root is last, so that it cannot lock the restore out.
        let last = restored.last().and_then(|one| one.target.clone());
        assert_eq!(last, Some(format!("{root}{access}")));

        // What the archive says of the restored pod is what it says of one that was made there.
        let expected = contents(&Pod::filled(root, access, description).archive());
        let actual = contents(&target.archive());
        assert_eq!(actual, expected);
    }
}

#[test]
fn a_restore_leaves_what_exists_and_reports_what_the_server_refuses() {
    let source = Pod::filled(OLD, ".acl", ".meta");
    source.forbid("files/two");
    let archive = source.archive();
    let target = Pod::empty(NEW, ".acl", ".meta");
    target.put(NEW, "", Vec::new());
    target.put("https://new.test/note", TURTLE, b"<a> <b> <c> .".to_vec());
    target.put("https://new.test/.acl", TURTLE, Vec::new());
    target.forbid("files/one");
    let restored = restore(&target.client(), &archive, NEW).expect("a restore");
    let outcome = |name: &str| outcome(&restored, &format!("{OLD}{name}"));
    for name in ["", "note", ".acl"] {
        assert!(matches!(outcome(name), RestoreOutcome::Exists), "{name}");
    }
    let refused = outcome("files/one");
    assert!(matches!(
        refused,
        RestoreOutcome::Refused(Outcome::Other(403))
    ));
    assert!(matches!(outcome("files/two"), RestoreOutcome::Unreadable));
    assert!(matches!(outcome("files/.acl"), RestoreOutcome::Written));
    let resources = target.resources.borrow();
    let (_, note) = resources.get("https://new.test/note").expect("the note");
    assert_eq!(note, b"<a> <b> <c> .");
    assert!(!resources.contains_key("https://new.test/files/two"));
}

#[test]
fn the_same_answers_at_the_same_times_give_the_same_bytes_and_no_second_export() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    let (mut one, mut two) = (Vec::new(), Vec::new());
    let first = pod.export(&mut one, "urn:x:first").expect("an export");
    assert!(first.appended && first.complete);
    assert_eq!((first.changed, first.outside.len()), (12, 0));
    let _ = pod.export(&mut two, "urn:x:first").expect("an export");
    assert_eq!(one, two);

    // The labels of blank nodes and the order of statements are no change.
    let note = "@prefix t: <https://terms.test/> . _:z t:knows _:z .
        <note> t:see <https://else.test/> ; t:text \"1\"^^t:Own, \"plain\" ; t:in <files/> ;
            t:knows _:b, _:a . _:a t:age 7 ; t:name \"Zoë\"@en . _:b t:name \"Zoë\"@fr .";
    let resources = pod.resources.borrow();
    let length = resources["https://old.test/pod/note"].1.len();
    drop(resources);
    // The entity tag of this server is the length.
    let note = format!("{note}{}", " ".repeat(length - note.len()));
    pod.put("https://old.test/pod/note", TURTLE, note.into_bytes());
    let again = pod.export(&mut one, "urn:x:second").expect("an export");
    assert!(!again.appended && again.complete);
    assert_eq!(one, two);
}

#[test]
fn a_later_export_records_changes_and_gives_a_tombstone_to_what_is_gone() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");
    let first = bytes.clone();
    // The container goes with its members, its access control document and the container in it.
    pod.remove("files/");
    pod.put("https://old.test/pod/blank", "text/plain", b"new".to_vec());
    let second = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(second.appended && second.complete);
    // Seven are gone, and the root and one resource changed.
    assert_eq!(second.changed, 9);
    assert!(bytes.starts_with(&first));
    let archive = Archive::read(&bytes).expect("an archive");
    assert_eq!(archive.exports(), ["urn:x:first", "urn:x:second"]);
    for observation in archive.observations() {
        let is_gone = observation
            .resource
            .starts_with("https://old.test/pod/files/");
        assert_eq!(observation.is_live(), !is_gone, "{}", observation.resource);
    }
    let blank = archive
        .observation("https://old.test/pod/blank")
        .expect("a resource");
    assert!(matches!(&blank.content, Content::Bytes(bytes) if bytes == b"new"));

    let target = Pod::empty(NEW, ".acl", ".meta");
    let restored = restore(&target.client(), &archive, NEW).expect("a restore");
    assert_eq!(restored.len(), 5);

    // A resource that comes back is live again.
    pod.put("https://old.test/pod/files/", "", Vec::new());
    let _ = pod.export(&mut bytes, "urn:x:third").expect("an export");
    let archive = Archive::read(&bytes).expect("an archive");
    let files = archive.observation("https://old.test/pod/files/");
    assert_eq!(files.map(|o| o.kind), Some(Kind::Container));
}

#[test]
fn a_resource_that_cannot_be_read_is_recorded_and_hides_no_other() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");
    pod.forbid("files/");
    pod.forbid("blank");
    pod.remove("note.meta");
    // A malformed line can hold the link that is missing.
    pod.link.set(Some("<https://old.test/x"));
    pod.put("https://old.test/pod/untyped", "", b"text".to_vec());
    let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(found.appended && !found.complete);
    let urls = ["blank", "files/", "untyped"].map(|name| format!("{OLD}{name}"));
    assert_eq!(found.unreadable, urls);
    let archive = Archive::read(&bytes).expect("an archive");
    let kind = |name: &str| {
        let observation = archive.observation(&format!("{OLD}{name}"));
        observation.map(|o| (o.kind, o.status))
    };
    assert_eq!(kind("blank"), Some((Kind::Unreadable, Some(403))));
    assert_eq!(kind("files/"), Some((Kind::Unreadable, Some(403))));
    assert_eq!(kind("untyped"), Some((Kind::Unreadable, Some(200))));
    // Nothing says that these are gone, so the archive keeps what it had.
    assert_eq!(kind("files/one"), Some((Kind::NonRdf, None)));
    assert_eq!(kind("files/.acl"), Some((Kind::Rdf, None)));
    assert_eq!(kind("note.meta"), Some((Kind::Rdf, None)));

    // Once each resource says all that it names, the description is known to be gone.
    pod.link.set(None);
    let _ = pod.export(&mut bytes, "urn:x:third").expect("an export");
    let archive = Archive::read(&bytes).expect("an archive");
    let meta = archive.observation("https://old.test/pod/note.meta");
    assert_eq!(meta.map(|o| o.kind), Some(Kind::Absent));
}

#[test]
fn an_auxiliary_resource_outside_the_root_is_named_and_not_read() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    pod.link
        .set(Some("<https://else.test/about>; rel=\"describedby\""));
    let mut bytes = Vec::new();
    let found = pod.export(&mut bytes, "urn:x:first").expect("an export");
    assert_eq!(found.outside, ["https://else.test/about"]);
    let archive = Archive::read(&bytes).expect("an archive");
    assert!(archive.observation("https://else.test/about").is_none());
}

#[test]
fn an_export_that_cannot_be_made_leaves_the_archive_as_it_was() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");
    let before = bytes.clone();

    let other = Pod::filled(NEW, ".acl", ".meta");
    let error = other.export(&mut bytes, "urn:x:second");
    assert!(matches!(error, Err(ArchiveError::OtherRoot { .. })));
    let error = pod.export(&mut bytes, "second");
    assert!(matches!(error, Err(ArchiveError::Name { .. })));
    pod.put("https://old.test/pod/more", "text/plain", Vec::new());
    // The name of an export stands for one export alone.
    let error = pod.export(&mut bytes, "urn:x:first");
    assert!(matches!(error, Err(ArchiveError::Write(_))), "{error:?}");
    let options = ExportOptions {
        export: "urn:x:second",
        agent: "https://agent.test/me",
        max_resources: 5,
    };
    let (client, clock) = (pod.client(), Ticks::default());
    let error = export(&client, &clock, OLD, &mut bytes, &options);
    assert!(matches!(error, Err(ArchiveError::Limit { limit: 5 })));
    let url = "https://old.test/pod/note";
    let error = export(&client, &clock, url, &mut bytes, &options);
    assert!(matches!(error, Err(ArchiveError::NotContainer { .. })));
    pod.forbid("");
    let error = pod.export(&mut bytes, "urn:x:second");
    assert!(matches!(error, Err(ArchiveError::Root(_))));
    assert_eq!(bytes, before);
}

#[test]
fn a_policy_document_for_the_root_is_restored_as_a_policy() {
    let source = Pod::empty(OLD, ".acr", ".meta");
    source.put(OLD, "", Vec::new());
    let policy = "@prefix acp: <http://www.w3.org/ns/solid/acp#> .
        <> a acp:AccessControlResource ; acp:resource <./> ; acp:accessControl <#own> .
        <#own> acp:apply [ acp:allow <http://www.w3.org/ns/auth/acl#Read> ] .";
    let url = "https://old.test/pod/.acr";
    source.put(url, TURTLE, policy.as_bytes().to_vec());
    let archive = source.archive();
    let target = Pod::empty(OLD, ".acr", ".meta");
    let restored = restore(&target.client(), &archive, OLD).expect("a restore");
    // As WAC, the document would be refused, since it gives nobody the control of the root.
    assert!(matches!(outcome(&restored, url), RestoreOutcome::Written));
    assert_eq!(contents(&target.archive()), contents(&archive));
}

#[test]
fn the_published_archives_are_read_as_the_profile_states() {
    let found = |bytes: &[u8], kind| {
        let archive = Archive::read(bytes).expect("an archive");
        let mut found = archive.observations().filter(|o| o.kind == kind);
        let status = found.next().expect("an observation").status;
        assert!(found.next().is_none());
        status
    };
    let refused = include_bytes!("vectors/container-observation-status-503.bin");
    assert_eq!(found(refused, Kind::Unreadable), Some(503));
    let silent = include_bytes!("vectors/container-observation-status-absent.bin");
    assert_eq!(found(silent, Kind::Unreadable), None);
    let gone = include_bytes!("vectors/container-current-latest.bin");
    assert_eq!(found(gone, Kind::Absent), None);
    let error = Archive::read(include_bytes!("vectors/container-kind-absent-graph.bin"));
    let Err(ArchiveError::Profile(violation)) = error else {
        panic!("{error:?}");
    };
    assert_eq!(violation.check.number(), 7);
}
