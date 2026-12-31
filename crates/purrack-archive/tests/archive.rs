// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Exports of a pod in memory, and restores of them into another one.

#![expect(clippy::expect_used, reason = "a failed step fails its test")]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use purrack_archive::{
    Archive, ArchiveError, Content, Existing, ExportOptions, Exported, Kind, RestoreOutcome,
    Restored, export, restore,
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
    /// One more line of the field `Link` for one resource, by its URL.
    links: RefCell<BTreeMap<String, String>>,
    /// What a listing puts after the URL of its container.
    subject_ending: Cell<&'static str>,
    /// Whether a listing also has the auxiliary resources.
    lists_all: Cell<bool>,
    /// How the server writes the start of its URLs in links and listings.
    spelling: Cell<&'static str>,
    /// Resources that the host is led away from, to a page of another server.
    moved: RefCell<BTreeSet<String>>,
    /// Whether each access control document refuses the client all that it governs.
    enforces: Cell<bool>,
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
            links: RefCell::default(),
            subject_ending: Cell::new(""),
            lists_all: Cell::new(false),
            spelling: Cell::new(root),
            moved: RefCell::default(),
            enforces: Cell::new(false),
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

    /// Whether a document governs `url`: its own one, or one of a container above it.
    fn is_governed(&self, url: &str) -> bool {
        let resources = self.resources.borrow();
        let subject = url.strip_suffix(self.access).unwrap_or(url);
        let above = subject
            .match_indices('/')
            .filter_map(|(at, _)| subject.get(..=at));
        above
            .chain([subject])
            .any(|url| resources.contains_key(&format!("{url}{}", self.access)))
    }

    fn spelled(&self, url: &str) -> String {
        url.replacen(self.root, self.spelling.get(), 1)
    }

    fn listing(&self, url: &str) -> Vec<u8> {
        let resources = self.resources.borrow();
        let members = resources.keys().filter(|member| {
            member.strip_prefix(url).is_some_and(|name| {
                let name = name.strip_suffix('/').unwrap_or(name);
                let is_listed = self.lists_all.get() || !self.is_auxiliary(member);
                !name.is_empty() && !name.contains('/') && is_listed
            })
        });
        let line = |member: &String| {
            let (url, member) = (self.spelled(url), self.spelled(member));
            let ending = self.subject_ending.get();
            format!("<{url}{ending}> <http://www.w3.org/ns/ldp#contains> <{member}> .\n")
        };
        members.map(line).collect::<String>().into_bytes()
    }

    fn get(&self, url: &str) -> Fetched {
        let mut headers = Vec::new();
        let mut field = |name: &str, value: String| headers.push((name.to_owned(), value));
        if !self.is_auxiliary(url) {
            let names = [("acl", self.access), ("describedby", self.description)];
            for (relation, ending) in names {
                let place = self.spelled(&format!("{url}{ending}"));
                field("link", format!("<{place}>; rel=\"{relation}\""));
            }
        }
        if url == self.root {
            let class = "http://www.w3.org/ns/pim/space#Storage";
            field("link", format!("<{class}>; rel=\"type\""));
        }
        if let Some(link) = self.links.borrow().get(url) {
            field("link", link.clone());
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
            final_url: self
                .moved
                .borrow()
                .contains(url)
                .then(|| "https://login.test/".to_owned()),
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
        if self.enforces.get() && self.is_governed(request.url) {
            return Ok(Fetched {
                status: 403,
                headers: Vec::new(),
                final_url: None,
                body: Vec::new(),
            });
        }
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

/// Numbers that are the same in each run.
struct Numbers(u64);

impl Numbers {
    /// A number below `end`.
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits") % end
    }

    fn one_in(&mut self, count: usize) -> bool {
        self.below(count) == 0
    }
}

/// The names in a generated pod. Each stands after its container.
const NAMES: [&str; 11] = [
    "", "a", "b", "d/", "d/a", "d/b", "d/e/", "d/e/a", "d/e/b", "m/", "m/a",
];

/// A pod with some of [`NAMES`], with access control documents, and with descriptions, some of
/// which are members too. If `has_circles`, resources can describe each other.
fn generated(numbers: &mut Numbers, has_circles: bool) -> Pod {
    let pod = Pod::empty(OLD, ".acl", ".meta");
    pod.lists_all.set(numbers.one_in(2));
    let mut there: Vec<&str> = Vec::new();
    for name in NAMES {
        let inside = name.strip_suffix('/').unwrap_or(name);
        let container = inside
            .rsplit_once('/')
            .map_or(0, |(above, _)| above.len() + 1);
        let container = inside.get(..container).unwrap_or_default();
        if name.is_empty() || there.contains(&container) && !numbers.one_in(5) {
            let media_type = if inside == name { TURTLE } else { "" };
            let media_type = if name.is_empty() { "" } else { media_type };
            let body = format!("<> <urn:x:p> \"{name}\", <{OLD}> .");
            pod.put(&format!("{OLD}{name}"), media_type, body.into_bytes());
            there.push(name);
        }
    }
    let mut free: BTreeSet<&str> = there.iter().copied().collect();
    free.retain(|name| !name.is_empty() && !name.ends_with('/'));
    for name in &there {
        let url = format!("{OLD}{name}");
        let has_document = numbers.one_in(2);
        if has_document {
            let rule = format!(
                "@prefix acl: <http://www.w3.org/ns/auth/acl#> . <#o> a acl:Authorization ;
                    acl:agent <https://b.test/> ; acl:accessTo <{url}> ; acl:default <{url}> ;
                    acl:mode acl:Read, acl:Write, acl:Control ."
            );
            pod.put(&format!("{url}.acl"), TURTLE, rule.into_bytes());
        }
        let candidates = free
            .iter()
            .filter(|to| *to > name || has_circles && *to != name);
        let candidates: Vec<&str> = candidates.copied().collect();
        if numbers.one_in(2) && !candidates.is_empty() {
            // The archive holds one subject for each description, so each gets one.
            let to = candidates[numbers.below(candidates.len())];
            free.remove(to);
            // An export reads the links of a document that is a member.
            let by_document = has_document && pod.lists_all.get() && numbers.one_in(2);
            let by = if by_document { ".acl" } else { "" };
            let link = format!("<{OLD}{to}>; rel=\"describedby\"");
            pod.links.borrow_mut().insert(format!("{url}{by}"), link);
        } else if numbers.one_in(2) {
            let about = format!("<{url}> <urn:x:topic> <#it> .");
            pod.put(&format!("{url}.meta"), TURTLE, about.into_bytes());
        }
    }
    pod
}

/// What the archive says of each live resource, but for what the server decides on a write.
fn state(archive: &Archive) -> BTreeMap<String, String> {
    let mut contents = contents(archive);
    let live = archive.observations().filter(|o| o.is_live());
    let live = live.map(|found| {
        let content = contents.remove(&found.resource);
        let places = (&found.parent, &found.auxiliary, &found.contains);
        (found.resource.clone(), format!("{content:?} {places:?}"))
    });
    live.collect()
}

#[test]
fn a_generated_pod_survives_a_restore_and_later_exports_lose_nothing_of_it() {
    for seed in 1..=16_u64 {
        let mut numbers = Numbers(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let has_circles = seed % 3 == 0;
        let pod = generated(&mut numbers, has_circles);
        let mut bytes = Vec::new();
        let first = pod.export(&mut bytes, "urn:x:first").expect("an export");
        assert!(first.complete, "seed {seed}");
        let archive = Archive::read(&bytes).expect("an archive");

        // Each access control document locks the restore out of what it governs at once.
        let target = Pod::empty(OLD, ".acl", ".meta");
        target.lists_all.set(pod.lists_all.get());
        target.links.replace(pod.links.borrow().clone());
        target.enforces.set(true);
        let existing = if has_circles {
            Existing::Complete
        } else {
            Existing::Leave
        };
        let restored = restore(&target.client(), &archive, OLD, existing).expect("a restore");
        for one in &restored {
            let is_written = matches!(one.outcome, RestoreOutcome::Written);
            assert!(is_written, "seed {seed}: {one:?}");
        }
        target.enforces.set(false);
        assert_eq!(state(&target.archive()), state(&archive), "seed {seed}");

        // Something is deleted, and the server refuses some of the rest or gives it in pages.
        let deleted = NAMES[1 + numbers.below(NAMES.len() - 1)];
        pod.remove(deleted);
        let there: BTreeSet<String> = pod.resources.borrow().keys().cloned().collect();
        for name in there.iter().filter_map(|url| url.strip_prefix(OLD)) {
            if !name.is_empty() && numbers.one_in(6) {
                pod.forbid(name);
            }
        }
        if numbers.one_in(4) {
            pod.link.set(Some("<?page=2>; rel=\"next\""));
        }
        let live = |bytes: &[u8]| -> BTreeSet<String> {
            let archive = Archive::read(bytes).expect("an archive");
            let live = archive.observations().filter(|o| o.is_live());
            live.map(|o| o.resource.clone()).collect()
        };
        let second = pod.export(&mut bytes, "urn:x:second").expect("an export");
        let lost: Vec<_> = there.difference(&live(&bytes)).cloned().collect();
        assert!(lost.is_empty(), "seed {seed}: {lost:?}");
        assert!(!second.complete || live(&bytes) == there, "seed {seed}");
        let third = pod.export(&mut bytes, "urn:x:third").expect("an export");
        assert!(!third.appended, "seed {seed}");

        // A document goes with what it governs, and each container is there for its members, also
        // if the archive has it from an earlier export alone.
        let archive = Archive::read(&bytes).expect("an archive");
        let target = Pod::empty(OLD, ".acl", ".meta");
        target.enforces.set(true);
        let restored = restore(&target.client(), &archive, OLD, existing).expect("a restore");
        let is_written = |url: &str| matches!(outcome(&restored, url), RestoreOutcome::Written);
        for found in archive.observations().filter(|o| o.is_live()) {
            let url = found.resource.as_str();
            let governs = found.auxiliary.as_ref().filter(|a| a.relation == "acl");
            if url.ends_with('/') {
                assert!(is_written(url), "seed {seed}: {url}");
            } else if let Some(place) = governs.filter(|_| found.kind != Kind::Unreadable) {
                let expected = is_written(&place.subject);
                assert_eq!(is_written(url), expected, "seed {seed}: {url}");
            }
        }

        // Once the server gives all again, the archive holds what is there and no more.
        pod.forbidden.borrow_mut().clear();
        pod.link.set(None);
        let whole = pod.export(&mut bytes, "urn:x:whole").expect("an export");
        assert!(whole.complete, "seed {seed}");
        let archive = Archive::read(&bytes).expect("an archive");
        assert_eq!(state(&archive), state(&pod.archive()), "seed {seed}");
    }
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
    // The caller can write the new root in another spelling than the client does.
    let spelled = "https://NEW.test:443/";
    for (asked, root, access, description) in [
        (OLD, OLD, ".acl", ".meta"),
        (NEW, NEW, ",access", ",about"),
        (spelled, NEW, ".acl", ".meta"),
    ] {
        let target = Pod::empty(root, access, description);
        let client = target.client();
        let restored = restore(&client, &archive, asked, Existing::Leave).expect("a restore");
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
    let restored = restore(&target.client(), &archive, NEW, Existing::Leave).expect("a restore");
    let outcome = |name: &str| outcome(&restored, &format!("{OLD}{name}"));
    for name in ["", "note"] {
        assert!(matches!(outcome(name), RestoreOutcome::Exists), "{name}");
    }
    for name in [".acl", "note.meta"] {
        let kept = matches!(outcome(name), RestoreOutcome::NotCreated);
        assert!(kept, "{name}");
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
fn a_restore_changes_the_rules_of_an_existing_container_only_if_it_is_asked_to() {
    let archive = Pod::filled(OLD, ".acl", ".meta").archive();
    let target = Pod::empty(NEW, ".acl", ".meta");
    for name in ["", "files/"] {
        target.put(&format!("{NEW}{name}"), "", Vec::new());
    }
    let tax = "https://new.test/files/tax";
    target.put(tax, "text/plain", b"private".to_vec());
    let rules = |target: &Pod| {
        let resources = target.resources.borrow();
        let rules = ["", "files/"].map(|name| format!("{NEW}{name}.acl"));
        rules.map(|url| resources.contains_key(&url))
    };
    let client = target.client();
    let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
    for name in [".acl", "files/.acl"] {
        let outcome = outcome(&restored, &format!("{OLD}{name}"));
        assert!(matches!(outcome, RestoreOutcome::NotCreated), "{outcome:?}");
    }
    assert_eq!(rules(&target), [false, false]);

    // The second run finds all resources, and writes the two documents that are missing.
    let restored = restore(&client, &archive, NEW, Existing::Complete).expect("a restore");
    let written = restored
        .iter()
        .filter(|one| matches!(one.outcome, RestoreOutcome::Written));
    let written: Vec<_> = written.map(|one| one.resource.as_str()).collect();
    let documents = [".acl", "files/.acl"].map(|name| format!("{OLD}{name}"));
    assert_eq!(written, [documents[1].as_str(), documents[0].as_str()]);
    assert_eq!(rules(&target), [true, true]);
}

#[test]
fn a_listed_access_control_document_is_restored_as_one() {
    let source = Pod::filled(OLD, ".acl", ".meta");
    source.lists_all.set(true);
    let archive = source.archive();
    let url = "https://old.test/pod/files/.acl";
    let document = archive.observation(url).expect("the document");
    assert_eq!(
        document.parent.as_deref(),
        Some("https://old.test/pod/files/")
    );
    assert_eq!(
        document.auxiliary.as_ref().map(|a| a.relation.as_str()),
        Some("acl")
    );

    let target = Pod::empty(NEW, ",access", ".meta");
    let restored = restore(&target.client(), &archive, NEW, Existing::Leave).expect("a restore");
    assert!(matches!(outcome(&restored, url), RestoreOutcome::Written));
    let resources = target.resources.borrow();
    assert!(resources.contains_key("https://new.test/files/,access"));
    assert!(!resources.contains_key("https://new.test/files/.acl"));
}

#[test]
fn a_deleted_access_control_document_is_gone_although_another_link_leads_outside() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    let outside = "<https://shapes.test/note>; rel=\"describedby\"";
    pod.link.set(Some(outside));
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");
    pod.remove("files/.acl");
    let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(found.appended);
    let archive = Archive::read(&bytes).expect("an archive");
    let document = archive.observation("https://old.test/pod/files/.acl");
    assert_eq!(document.map(|o| o.kind), Some(Kind::Absent));
}

#[test]
fn a_description_outlives_its_resource_if_its_container_is_not_read_in_full() {
    let pod = Pod::empty(OLD, ".acl", ".meta");
    let (photo, about) = (format!("{OLD}photo"), format!("{OLD}about/photo"));
    for name in ["", "about/"] {
        pod.put(&format!("{OLD}{name}"), "", Vec::new());
    }
    pod.put(&photo, "text/plain", b"photo".to_vec());
    pod.put(&about, TURTLE, b"<> <urn:x:p> 1 .".to_vec());
    let link = format!("<{about}>; rel=\"describedby\"");
    pod.links.borrow_mut().insert(photo.clone(), link);
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");
    let subject = |bytes: &[u8]| {
        let archive = Archive::read(bytes).expect("an archive");
        let found = archive.observation(&about).expect("the description");
        assert!(found.is_live() && found.parent.is_some());
        found.auxiliary.as_ref().map(|a| a.subject.clone())
    };
    assert_eq!(subject(&bytes), Some(photo.clone()));

    // The listing can still hold the description, which now belongs to nothing.
    pod.remove("photo");
    pod.forbid("about/");
    let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(found.appended && !found.complete);
    assert_eq!(subject(&bytes), None);
    let archive = Archive::read(&bytes).expect("an archive");
    let gone = archive.observation(&photo).map(|o| o.kind);
    assert_eq!(gone, Some(Kind::Absent));
}

#[test]
fn a_resource_that_one_name_still_leads_to_keeps_the_other_while_it_may_hold() {
    let pod = Pod::empty(OLD, ".acl", ".meta");
    let [folder, member, note] = ["m/", "m/a", "note"].map(|name| format!("{OLD}{name}"));
    for url in [OLD, folder.as_str()] {
        pod.put(url, "", Vec::new());
    }
    for url in [&member, &note] {
        pod.put(url, "text/plain", b"text".to_vec());
    }
    let link = format!("<{member}>; rel=\"describedby\"");
    pod.links.borrow_mut().insert(note.clone(), link);
    let mut first = Vec::new();
    let _ = pod.export(&mut first, "urn:x:first").expect("an export");

    // The link leads to the member while the container refuses, and the other way round.
    for refused in ["m/", "note"] {
        let mut bytes = first.clone();
        pod.forbidden.borrow_mut().clear();
        pod.forbid(refused);
        let _ = pod.export(&mut bytes, "urn:x:second").expect("an export");
        let archive = Archive::read(&bytes).expect("an archive");
        let found = archive.observation(&member).expect("the member");
        assert_eq!(found.parent.as_ref(), Some(&folder), "{refused}");
        let subject = found.auxiliary.as_ref().map(|a| &a.subject);
        assert_eq!(subject, Some(&note), "{refused}");
    }
}

#[test]
fn a_document_that_another_one_replaced_governs_nothing() {
    let filled = |access| {
        let pod = Pod::empty(OLD, access, ".meta");
        pod.put(OLD, "", Vec::new());
        pod.put(&format!("{OLD}note"), "text/plain", b"text".to_vec());
        let rule = format!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#> . <#o> a acl:Authorization ;
                acl:agent <https://{}.test/> ; acl:accessTo <{OLD}note> ;
                acl:mode acl:Read, acl:Control .",
            access.trim_start_matches('.')
        );
        pod.put(&format!("{OLD}note{access}"), TURTLE, rule.into_bytes());
        pod
    };
    let mut bytes = Vec::new();
    let _ = filled(".acl")
        .export(&mut bytes, "urn:x:first")
        .expect("an export");
    // The server names another document now, and its listing can still hold the old one. The field
    // `Link` can name more than it says.
    for link in [
        "<?page=2>; rel=\"next\"",
        "<?page=2>; rel=\"next\", <broken",
    ] {
        let mut bytes = bytes.clone();
        let pod = filled(".acr");
        pod.link.set(Some(link));
        let _ = pod.export(&mut bytes, "urn:x:second").expect("an export");
        let archive = Archive::read(&bytes).expect("an archive");
        let old = archive.observation(&format!("{OLD}note.acl"));
        let old = old.expect("the old document");
        assert!(old.is_live() && old.auxiliary.is_none(), "{link}: {old:?}");

        let target = Pod::empty(NEW, ".acl", ".meta");
        let client = target.client();
        let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
        let new = outcome(&restored, &format!("{OLD}note.acr"));
        assert!(matches!(new, RestoreOutcome::Written), "{link}: {new:?}");
        let old = outcome(&restored, &old.resource);
        assert!(matches!(old, RestoreOutcome::AccessName), "{link}: {old:?}");
    }
}

#[test]
fn links_that_an_export_does_not_read_prove_nothing() {
    let pod = Pod::empty(OLD, ".acl", ".meta");
    pod.put(OLD, "", Vec::new());
    let (document, why) = (format!("{OLD}.acl"), format!("{OLD}why.meta"));
    for url in [&document, &why] {
        pod.put(url, TURTLE, Vec::new());
    }
    let link = format!("<{why}>; rel=\"describedby\"");
    pod.links.borrow_mut().insert(document, link);
    pod.lists_all.set(true);
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");

    // Now only a link leads to the document, and an export does not follow its links in turn.
    pod.lists_all.set(false);
    let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(!found.complete);
    let archive = Archive::read(&bytes).expect("an archive");
    let kind = archive.observation(&why).map(|found| found.kind);
    assert_eq!(kind, Some(Kind::Rdf));
}

#[test]
fn a_resource_that_its_own_document_names_as_a_description_is_restored() {
    let pod = Pod::empty(OLD, ".acl", ".meta");
    let (note, document) = (format!("{OLD}note"), format!("{OLD}note.acl"));
    pod.put(OLD, "", Vec::new());
    pod.put(&note, "text/plain", b"text".to_vec());
    pod.put(&document, TURTLE, Vec::new());
    let link = format!("<{note}>; rel=\"describedby\"");
    pod.links.borrow_mut().insert(document, link);
    pod.lists_all.set(true);
    let target = Pod::empty(NEW, ".acl", ".meta");
    let client = target.client();
    let restored = restore(&client, &pod.archive(), NEW, Existing::Leave).expect("a restore");
    let written = outcome(&restored, &note);
    assert!(matches!(written, RestoreOutcome::Written), "{written:?}");
}

#[test]
fn a_listed_description_of_an_existing_resource_is_written_only_if_it_is_asked_for() {
    let source = Pod::filled(OLD, ".acl", ".meta");
    source.lists_all.set(true);
    let archive = source.archive();
    let target = Pod::empty(NEW, ".acl", ".meta");
    target.put("https://new.test/note", TURTLE, Vec::new());
    let client = target.client();
    let meta = "https://old.test/pod/note.meta";
    let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
    let kept = outcome(&restored, meta);
    assert!(matches!(kept, RestoreOutcome::NotCreated), "{kept:?}");
    let restored = restore(&client, &archive, NEW, Existing::Complete).expect("a restore");
    let written = outcome(&restored, meta);
    assert!(matches!(written, RestoreOutcome::Written), "{written:?}");
}

#[test]
fn resources_that_describe_each_other_are_gone_with_their_folder() {
    let pod = Pod::empty(OLD, ".acl", ".meta");
    let (folder, a, b) = (format!("{OLD}d/"), format!("{OLD}d/a"), format!("{OLD}d/b"));
    pod.put(OLD, "", Vec::new());
    pod.put(&folder, "", Vec::new());
    pod.put(&a, TURTLE, b"<> <urn:x:p> 1 .".to_vec());
    pod.put(&b, TURTLE, b"<> <urn:x:p> 2 .".to_vec());
    pod.links
        .borrow_mut()
        .insert(a.clone(), format!("<{b}>; rel=\"describedby\""));
    pod.links
        .borrow_mut()
        .insert(b.clone(), format!("<{a}>; rel=\"describedby\""));
    pod.lists_all.set(true);
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");

    pod.remove("d/");
    let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(found.appended && found.complete);
    let archive = Archive::read(&bytes).expect("an archive");
    for url in [&folder, &a, &b] {
        let kind = archive.observation(url).map(|o| o.kind);
        assert_eq!(kind, Some(Kind::Absent), "{url}");
    }
}

#[test]
fn a_description_is_restored_after_the_resource_that_it_describes() {
    let source = Pod::empty(OLD, ".acl", ".meta");
    let (photo, ttl, catalog) = (
        format!("{OLD}photo"),
        format!("{OLD}photo.ttl"),
        format!("{OLD}catalog"),
    );
    source.put(OLD, "", Vec::new());
    source.put(&photo, "image/png", vec![1, 2, 3]);
    source.put(&ttl, TURTLE, b"<> <urn:x:p> 1 .".to_vec());
    source.put(&catalog, TURTLE, b"<> <urn:x:p> 2 .".to_vec());
    source
        .links
        .borrow_mut()
        .insert(photo, format!("<{ttl}>; rel=\"describedby\""));
    source
        .links
        .borrow_mut()
        .insert(ttl.clone(), format!("<{catalog}>; rel=\"describedby\""));
    let archive = source.archive();

    let target = Pod::empty(NEW, ".acl", ".meta");
    let restored = restore(&target.client(), &archive, NEW, Existing::Leave).expect("a restore");
    let written = outcome(&restored, &ttl);
    assert!(matches!(written, RestoreOutcome::Written), "{written:?}");
    let written = outcome(&restored, &catalog);
    assert!(matches!(written, RestoreOutcome::Written), "{written:?}");
}

#[test]
fn listed_descriptions_of_each_other_are_written_only_if_the_caller_asks_for_all() {
    let source = Pod::empty(OLD, ".acl", ".meta");
    let (one, two) = (format!("{OLD}one"), format!("{OLD}two"));
    source.put(OLD, "", Vec::new());
    for (url, other) in [(&one, &two), (&two, &one)] {
        source.put(url, TURTLE, b"<> <urn:x:p> 1 .".to_vec());
        let link = format!("<{other}>; rel=\"describedby\"");
        source.links.borrow_mut().insert(url.clone(), link);
    }
    let archive = source.archive();
    let target = Pod::empty(NEW, ".acl", ".meta");
    let client = target.client();
    let restored = restore(&client, &archive, NEW, Existing::Leave).expect("a restore");
    for url in [&one, &two] {
        let kept = outcome(&restored, url);
        assert!(matches!(kept, RestoreOutcome::NotCreated), "{kept:?}");
    }
    let restored = restore(&client, &archive, NEW, Existing::Complete).expect("a restore");
    for url in [&one, &two] {
        let written = outcome(&restored, url);
        assert!(matches!(written, RestoreOutcome::Written), "{written:?}");
    }
}

#[test]
fn access_documents_are_restored_last_also_for_a_description() {
    let source = Pod::empty(OLD, ".acl", ".meta");
    let (photo, ttl) = (format!("{OLD}photo"), format!("{OLD}photo.ttl"));
    source.put(OLD, "", Vec::new());
    source.put(&photo, "image/png", vec![1, 2, 3]);
    source.put(&ttl, TURTLE, b"<> <urn:x:p> 1 .".to_vec());
    source
        .links
        .borrow_mut()
        .insert(photo, format!("<{ttl}>; rel=\"describedby\""));
    for url in [OLD.to_owned(), ttl.clone()] {
        let rule = format!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
            <{url}.acl#o> a acl:Authorization ; acl:agent <https://agent.test/me> ;
                acl:accessTo <{url}> ; acl:mode acl:Read, acl:Write, acl:Control ."
        );
        source.put(&format!("{url}.acl"), TURTLE, rule.into_bytes());
    }
    let archive = source.archive();

    let target = Pod::empty(NEW, ".acl", ".meta");
    let restored = restore(&target.client(), &archive, NEW, Existing::Leave).expect("a restore");
    for one in &restored {
        let written = matches!(one.outcome, RestoreOutcome::Written);
        assert!(written, "{one:?}");
    }
    let place = |url: &str| restored.iter().position(|one| one.resource == url);
    let document = place(&format!("{ttl}.acl"));
    assert!(place(&ttl) < document);
    // The document of the root is last, so that it cannot refuse the others.
    assert_eq!(place(&format!("{OLD}.acl")), Some(restored.len() - 1));
}

#[test]
fn no_spelling_of_a_url_and_no_partial_listing_makes_a_resource_count_as_gone() {
    let pod = Pod::filled(OLD, ".acl", ".meta");
    let mut bytes = Vec::new();
    let _ = pod.export(&mut bytes, "urn:x:first").expect("an export");
    let gone = |bytes: &[u8]| {
        let archive = Archive::read(bytes).expect("an archive");
        let gone = archive.observations().filter(|o| !o.is_live());
        gone.map(|o| o.resource.clone()).collect::<Vec<_>>()
    };
    // The client reads the first as its own URLs. It does not know the others as those.
    for (spelling, complete) in [
        ("https://OLD.test:443/pod/", true),
        ("https://old.test/%70od/", false),
        ("http://old.test/pod/", false),
    ] {
        let mut bytes = bytes.clone();
        pod.spelling.set(spelling);
        let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
        assert_eq!(found.complete, complete, "{spelling}");
        assert!(gone(&bytes).is_empty(), "{spelling}");
        // The document is the same one in another spelling, and stays the one of its container.
        let archive = Archive::read(&bytes).expect("an archive");
        let document = archive.observation("https://old.test/pod/.acl");
        let place = document.and_then(|found| found.auxiliary.as_ref());
        assert!(
            place.is_some_and(|place| place.relation == "acl"),
            "{spelling}"
        );
    }
    pod.spelling.set(OLD);
    for ending in ["?page=1", "#this"] {
        let mut bytes = bytes.clone();
        pod.subject_ending.set(ending);
        let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
        assert!(!found.complete, "{ending}");
        assert!(gone(&bytes).is_empty(), "{ending}");
    }
    pod.subject_ending.set("");

    // The listing is the first of its pages, and the host is led away from the description.
    pod.remove("blank");
    pod.link.set(Some("<?page=2>; rel=\"next\""));
    let meta = "https://old.test/pod/note.meta";
    pod.moved.borrow_mut().insert(meta.to_owned());
    let found = pod.export(&mut bytes, "urn:x:second").expect("an export");
    assert!(!found.complete);
    assert_eq!(found.unreadable, [meta]);
    assert_eq!(gone(&bytes), Vec::<String>::new());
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
    let restored = restore(&target.client(), &archive, NEW, Existing::Leave).expect("a restore");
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
    // The server names this one still, and says that it has none.
    assert_eq!(kind("note.meta"), Some((Kind::Absent, None)));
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
    let restored = restore(&target.client(), &archive, OLD, Existing::Leave).expect("a restore");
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
